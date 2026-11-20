//! The data-driven probe build-flag policy (`probes.toml`); spec: docs/design/probe-config.md.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};
use serde::Deserialize;

use crate::probe::BuildEnv;
use crate::recipe::{EnvOps, EnvValue};

/// The reference policy, embedded so probes (and their tests) render
/// without filesystem access. Also the text tmpfiles seeds into /etc.
const DEFAULT_PROBES_TOML: &str = include_str!("../contrib/factory/probes.toml");

/// The per-distro policy a caller installs, once per process. The first
/// `active()` read latches the built-in default.
static ACTIVE: OnceLock<ProbePolicy> = OnceLock::new();

/// Variable names the pipeline injects per build. They may be
/// referenced as `$name` in templates but must NOT be set in `[vars]`
/// (the loader rejects that collision).
const RESERVED_RUNTIME_VARS: &[&str] = &[
    "src",
    "build_dir",
    "libdir",
    "arch",
    "staging",
    "source_date_epoch",
    "pkg_name",
    "pkg_version",
    "pkg_release",
    "jobs",
];

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("reading probes.toml at {0}: {1}")]
    Read(std::path::PathBuf, std::io::Error),
    #[error("probes.toml parse error: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("unsupported probes.toml schema_version {0} (expected 1)")]
    SchemaVersion(u32),
    #[error("[vars] may not define reserved runtime variable `{0}`")]
    ReservedVar(String),
    #[error("template references unknown variable `${0}`")]
    UnknownVar(String),
    #[error("unterminated `${{` in template `{0}`")]
    UnterminatedVar(String),
    #[error("probe `{probe}` lists phase `{phase}` with no matching [probe.{probe}.{phase}] table")]
    MissingPhaseTable { probe: String, phase: String },
    #[error("probe `{probe}` has an unknown phase kind `{phase}` (configure|build|install)")]
    UnknownPhase { probe: String, phase: String },
    #[error("probe `{0}` lists `check` in phases; the suite belongs in [probe.{0}.check] alone, run post-gate")]
    CheckInPhases(String),
    #[error("[order] entry must be a non-empty probe name")]
    OrderNameEmpty,
    #[error("[order] lists probe `{0}` more than once")]
    OrderDuplicate(String),
    #[error("[order] lists `{0}`, which has no [probe.{0}] table")]
    OrderUnknownProbe(String),
    #[error("probe `{0}` has a [probe.{0}] table but is absent from [order]")]
    ProbeUnranked(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    schema_version: u32,
    #[serde(default)]
    order: Vec<String>,
    #[serde(default)]
    vars: BTreeMap<String, String>,
    tuning: RawTuning,
    #[serde(default)]
    env: RawEnv,
    #[serde(default)]
    probe: BTreeMap<String, RawProbe>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTuning {
    jobs: u32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnv {
    #[serde(default)]
    always: BTreeMap<String, String>,
    #[serde(default)]
    repro: RawRepro,
    // Per arch; contract is not opt-outable because the linker AND-merges it (toolchain-flags.md).
    #[serde(default)]
    baseline: BTreeMap<String, RawFlagSet>,
    #[serde(default)]
    contract: BTreeMap<String, RawFlagSet>,
    #[serde(default)]
    hardening: BTreeMap<String, RawFlagSet>,
    // Opt-in per recipe via [build] lto; appended after hardening.
    #[serde(default)]
    lto: BTreeMap<String, RawFlagSet>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepro {
    #[serde(default)]
    cflags_prepend: Vec<String>,
    #[serde(default)]
    cflags_default: Vec<String>,
    #[serde(default)]
    ldflags_prepend: Vec<String>,
    // rustc omits --build-id unless told, and debuginfo is keyed on it.
    #[serde(default)]
    rustflags_prepend: Vec<String>,
}

/// A CFLAGS/CXXFLAGS + LDFLAGS set (used for all four floor tiers:
/// `[env.baseline]`, `[env.contract]`, `[env.hardening]` and `[env.lto]`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFlagSet {
    #[serde(default)]
    cflags: Vec<String>,
    #[serde(default)]
    ldflags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProbe {
    phases: Vec<String>,
    #[serde(default)]
    inject_repro: bool,
    #[serde(default)]
    inject_floor: bool,
    // Exporting CFLAGS would replace a hand-written Makefile's `CFLAGS ?=` default.
    #[serde(default)]
    inject_link: bool,
    #[serde(default)]
    inject_rustflags: bool,
    // Ordered: emitted in declaration order, so probes whose env order
    // is observable (go's GOBIN/GOFLAGS/...) stay byte-stable.
    #[serde(default)]
    env: Vec<EnvVar>,
    configure: Option<RawPhase>,
    build: Option<RawPhase>,
    install: Option<RawPhase>,
    check: Option<RawPhase>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvVar {
    key: String,
    value: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPhase {
    command: String,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
    wrapper: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PhaseKind {
    Configure,
    Build,
    Install,
}

impl PhaseKind {
    fn parse(s: &str) -> Option<PhaseKind> {
        match s {
            "configure" => Some(PhaseKind::Configure),
            "build" => Some(PhaseKind::Build),
            "install" => Some(PhaseKind::Install),
            _ => None,
        }
    }
    fn wrap(self, cmd: Command) -> Phase {
        match self {
            PhaseKind::Configure => Phase::Configure(cmd),
            PhaseKind::Build => Phase::Build(cmd),
            PhaseKind::Install => Phase::Install(cmd),
        }
    }
}

struct ProbeSpec {
    phases: Vec<(PhaseKind, RawPhase)>,
    inject_repro: bool,
    inject_floor: bool,
    inject_link: bool,
    inject_rustflags: bool,
    env: Vec<(String, String)>,
    // Never in `phases`: the suite runs post-gate and must not fail the build.
    check: Option<RawPhase>,
}

/// A loaded, validated probe build-flag policy.
pub struct ProbePolicy {
    order: Vec<String>,
    vars: BTreeMap<String, String>,
    jobs: u32,
    env_always: BTreeMap<String, String>,
    repro: RawRepro,
    baseline: BTreeMap<String, RawFlagSet>,
    contract: BTreeMap<String, RawFlagSet>,
    hardening: BTreeMap<String, RawFlagSet>,
    lto: BTreeMap<String, RawFlagSet>,
    probes: BTreeMap<String, ProbeSpec>,
    fingerprint: String,
    source: String,
}

impl ProbePolicy {
    /// The compiled-in reference policy; the same text tmpfiles seeds into /etc.
    pub fn builtin() -> &'static ProbePolicy {
        static BUILTIN: OnceLock<ProbePolicy> = OnceLock::new();
        BUILTIN.get_or_init(|| {
            ProbePolicy::parse(DEFAULT_PROBES_TOML)
                .expect("compiled-in default_probes.toml must parse and validate")
        })
    }

    /// The active policy for this process. The first call with none set
    /// latches the built-in default, so one process never renders under two.
    pub fn active() -> &'static ProbePolicy {
        ACTIVE.get_or_init(|| {
            ProbePolicy::parse(DEFAULT_PROBES_TOML)
                .expect("compiled-in default_probes.toml must parse and validate")
        })
    }

    /// Set-once, before any `active()` read; `false` when a policy (or the latched default) is in place.
    pub fn set_active(policy: ProbePolicy) -> bool {
        ACTIVE.set(policy).is_ok()
    }

    pub fn load(path: &std::path::Path) -> Result<ProbePolicy, PolicyError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| PolicyError::Read(path.to_path_buf(), e))?;
        ProbePolicy::parse(&text)
    }

    /// Probe precedence, highest first; names exactly the `[probe.*]` tables.
    pub fn probe_order(&self) -> &[String] {
        &self.order
    }

    /// SHA-256 (hex) of the source text: the provenance stamp for an unversioned file.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The bytes `fingerprint` hashes, kept so `policies/<sha>` can be published.
    pub fn source_text(&self) -> &str {
        &self.source
    }

    /// Byte-identical to the compiled-in default; content, not load path, decides.
    pub fn is_builtin(&self) -> bool {
        self.fingerprint == ProbePolicy::builtin().fingerprint
    }

    /// For probes that drive rustc directly, which never reads RUSTFLAGS.
    pub fn rustflags_prepend(&self) -> &[String] {
        &self.repro.rustflags_prepend
    }

    /// The `make -j` budget; payload compression borrows it.
    pub fn jobs(&self) -> u32 {
        self.jobs
    }

    pub fn parse(text: &str) -> Result<ProbePolicy, PolicyError> {
        let raw: RawPolicy = toml::from_str(text)?;
        if raw.schema_version != 1 {
            return Err(PolicyError::SchemaVersion(raw.schema_version));
        }
        for k in raw.vars.keys() {
            if RESERVED_RUNTIME_VARS.contains(&k.as_str()) {
                return Err(PolicyError::ReservedVar(k.clone()));
            }
        }

        let mut probes = BTreeMap::new();
        for (name, rp) in raw.probe {
            let mut phases = Vec::with_capacity(rp.phases.len());
            for ph in &rp.phases {
                if ph == "check" {
                    return Err(PolicyError::CheckInPhases(name));
                }
                let kind = PhaseKind::parse(ph).ok_or_else(|| PolicyError::UnknownPhase {
                    probe: name.clone(),
                    phase: ph.clone(),
                })?;
                let spec = match kind {
                    PhaseKind::Configure => rp.configure.clone(),
                    PhaseKind::Build => rp.build.clone(),
                    PhaseKind::Install => rp.install.clone(),
                }
                .ok_or_else(|| PolicyError::MissingPhaseTable {
                    probe: name.clone(),
                    phase: ph.clone(),
                })?;
                phases.push((kind, spec));
            }
            probes.insert(
                name,
                ProbeSpec {
                    phases,
                    inject_repro: rp.inject_repro,
                    inject_floor: rp.inject_floor,
                    inject_link: rp.inject_link,
                    inject_rustflags: rp.inject_rustflags,
                    env: rp.env.into_iter().map(|e| (e.key, e.value)).collect(),
                    check: rp.check,
                },
            );
        }

        validate_order(&raw.order, &probes)?;

        let policy = ProbePolicy {
            order: raw.order,
            vars: raw.vars,
            jobs: raw.tuning.jobs,
            env_always: raw.env.always,
            repro: raw.env.repro,
            baseline: raw.env.baseline,
            contract: raw.env.contract,
            hardening: raw.env.hardening,
            lto: raw.env.lto,
            probes,
            fingerprint: sha256_hex(text),
            source: text.to_string(),
        };
        policy.validate_templates()?;
        Ok(policy)
    }

    /// Every `$var` in every template must resolve to either a policy
    /// `[vars]` key or a reserved runtime var. Validated once at load so
    /// rendering is infallible for a complete [`Ctx`].
    fn validate_templates(&self) -> Result<(), PolicyError> {
        let mut known: Vec<&str> = self.vars.keys().map(|s| s.as_str()).collect();
        known.extend(RESERVED_RUNTIME_VARS);
        let check = |tpl: &str| check_vars(tpl, &known);

        for v in self.env_always.values() {
            check(v)?;
        }
        for v in self
            .repro
            .cflags_prepend
            .iter()
            .chain(&self.repro.cflags_default)
            .chain(&self.repro.ldflags_prepend)
        {
            check(v)?;
        }
        for h in self
            .baseline
            .values()
            .chain(self.contract.values())
            .chain(self.hardening.values())
            .chain(self.lto.values())
        {
            for v in h.cflags.iter().chain(&h.ldflags) {
                check(v)?;
            }
        }
        for spec in self.probes.values() {
            for (_, v) in &spec.env {
                check(v)?;
            }
            for ph in spec.phases.iter().map(|(_, p)| p).chain(spec.check.as_ref()) {
                check(&ph.command)?;
                if let Some(w) = &ph.wrapper {
                    check(w)?;
                }
                if let Some(c) = &ph.cwd {
                    check(c)?;
                }
                for a in &ph.args {
                    if !is_splat(a) {
                        check(a)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Panics only on a policy bug: an undefined probe or a template the loader should have refused.
    pub fn build_plan_for(
        &self,
        probe_name: &str,
        source_tree: &Path,
        env: &BuildEnv,
    ) -> BuildPlan {
        let spec = self
            .probes
            .get(probe_name)
            .unwrap_or_else(|| panic!("probe `{probe_name}` is not defined in the active policy"));
        let ctx = self.ctx_for(source_tree, env);

        let phases = spec
            .phases
            .iter()
            .map(|(kind, ph)| kind.wrap(self.render_phase(ph, &ctx)))
            .collect();
        let plan_env = self.compose_env(spec, &ctx, &env.extra_env, &env.env_ops);

        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases,
            env: plan_env,
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            work_dir: None,
        }
    }

    /// The probe's check command, never part of the build plan: it runs post-gate.
    pub fn check_phase_for(
        &self,
        probe_name: &str,
        source_tree: &Path,
        env: &BuildEnv,
    ) -> Option<Command> {
        let raw = self.probes.get(probe_name)?.check.as_ref()?;
        let ctx = self.ctx_for(source_tree, env);
        Some(self.render_phase(raw, &ctx))
    }

    /// A recipe `[check]` override; an absent cwd inherits `[probe.<name>.check].cwd`.
    pub fn render_check_override(
        &self,
        probe_name: &str,
        command: &str,
        args: &[String],
        cwd: Option<&str>,
        source_tree: &Path,
        env: &BuildEnv,
    ) -> Command {
        match self.try_render_check_override(probe_name, command, args, cwd, source_tree, env) {
            Ok(cmd) => cmd,
            // The check is advisory: a non-zero exit records FailedToRun and the message
            // lands in the check log, where a dropped cwd would have run in the wrong dir.
            Err(msg) => Command::new("/bin/sh")
                .arg("-c")
                .arg("printf '%s\\n' \"$1\" >&2; exit 1")
                .arg("sh")
                .arg(format!("check not run: {msg}")),
        }
    }

    fn try_render_check_override(
        &self,
        probe_name: &str,
        command: &str,
        args: &[String],
        cwd: Option<&str>,
        source_tree: &Path,
        env: &BuildEnv,
    ) -> Result<Command, String> {
        let ctx = self.ctx_for(source_tree, env);
        let mut cmd = Command::new(command.to_string()).args(args.to_vec());
        let cwd_tmpl = cwd.map(str::to_string).or_else(|| {
            self.probes
                .get(probe_name)
                .and_then(|s| s.check.as_ref())
                .and_then(|c| c.cwd.clone())
        });
        if let Some(t) = cwd_tmpl {
            let rendered = subst(&t, &ctx.vars).map_err(|e| match e {
                PolicyError::UnknownVar(n) => format!("unknown variable `${n}` in [check].cwd"),
                other => format!("[check].cwd: {other}"),
            })?;
            cmd = cmd.cwd(rendered);
        }
        Ok(cmd)
    }

    fn ctx_for(&self, source_tree: &Path, env: &BuildEnv) -> Ctx {
        let src = source_tree.display().to_string();
        let build_dir = source_tree.join("build").display().to_string();
        let mut vars = self.vars.clone();
        vars.insert("src".into(), src);
        vars.insert("build_dir".into(), build_dir);
        vars.insert("libdir".into(), env.libdir.clone());
        vars.insert("arch".into(), env.arch.clone());
        vars.insert("staging".into(), env.staging.display().to_string());
        vars.insert("source_date_epoch".into(), env.source_date_epoch.to_string());
        vars.insert("pkg_name".into(), env.pkg_name.clone());
        vars.insert("pkg_version".into(), env.pkg_version.clone());
        vars.insert("pkg_release".into(), env.pkg_release.clone());
        // Serial-aware count for tools that take an explicit `-j N`
        // (e.g. cmake `-j $jobs`). $jobs_flag drops entirely instead.
        vars.insert(
            "jobs".into(),
            if env.serial { "1".into() } else { self.jobs.to_string() },
        );
        Ctx {
            vars,
            jobs: self.jobs,
            serial: env.serial,
            hardening: env.hardening,
            lto: env.lto,
            arch: env.arch.clone(),
            probe_args: env.probe_args.clone(),
        }
    }

    fn render_phase(&self, ph: &RawPhase, ctx: &Ctx) -> Command {
        let program = subst(&ph.command, &ctx.vars).expect("validated template");
        let args: Vec<String> = ph.args.iter().flat_map(|a| expand_arg(a, ctx)).collect();

        if let Some(wrapper) = &ph.wrapper {
            // The wrapper is raw shell text: substitute its $vars
            // shell-quoted, then splice the quoted program and args.
            let quoted_cmd = shell_single_quote(&program);
            let quoted_args = args
                .iter()
                .map(|a| shell_single_quote(a))
                .collect::<Vec<_>>()
                .join(" ");
            let script = subst_quoted(wrapper, &ctx.vars)
                .expect("validated template")
                .replace("{command}", &quoted_cmd)
                .replace("{args}", &quoted_args);
            return Command::new("/bin/sh").arg("-c").arg(script);
        }

        let mut cmd = Command::new(program).args(args);
        if let Some(cwd) = &ph.cwd {
            cmd = cmd.cwd(subst(cwd, &ctx.vars).expect("validated template"));
        }
        cmd
    }

    fn compose_env(
        &self,
        spec: &ProbeSpec,
        ctx: &Ctx,
        extra_env: &[(String, String)],
        env_ops: &[(String, EnvOps)],
    ) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for (k, vtpl) in &self.env_always {
            out.push((k.clone(), subst(vtpl, &ctx.vars).expect("validated template")));
        }

        // An arch with no block gets no floor; hardening is opt-out, lto opt-in.
        let mut floor: Vec<&RawFlagSet> = Vec::new();
        for tier in [&self.baseline, &self.contract] {
            floor.extend(tier.get(&ctx.arch));
        }
        if ctx.hardening {
            floor.extend(self.hardening.get(&ctx.arch));
        }
        if ctx.lto {
            floor.extend(self.lto.get(&ctx.arch));
        }
        let floor_c: &[&RawFlagSet] = if spec.inject_floor { &floor } else { &[] };
        let floor_ld: &[&RawFlagSet] = if spec.inject_floor || spec.inject_link {
            &floor
        } else {
            &[]
        };
        // TOML gives one key a scalar (replace) or an ops table (edit), never both.
        let flag_override = |key: &str| -> Option<EnvValue> {
            if let Some((_, v)) = extra_env.iter().find(|(k, _)| k == key) {
                Some(EnvValue::Set(v.clone()))
            } else {
                env_ops
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, o)| EnvValue::Ops(o.clone()))
            }
        };

        if spec.inject_repro || spec.inject_link || spec.inject_rustflags || !floor_c.is_empty() {
            let user_cflags = flag_override("CFLAGS");
            let user_cxxflags = flag_override("CXXFLAGS");
            let user_ldflags = flag_override("LDFLAGS");
            // Folded only when composed, or a recipe RUSTFLAGS would be swallowed.
            let mut folded: Vec<&str> = FLAG_KEYS.to_vec();
            let user_rustflags = if spec.inject_rustflags {
                folded.push(RUSTFLAGS_KEY);
                flag_override(RUSTFLAGS_KEY)
            } else {
                None
            };
            let other: Vec<(String, String)> = extra_env
                .iter()
                .filter(|(k, _)| !folded.contains(&k.as_str()))
                .cloned()
                .collect();
            // An empty `CFLAGS=` would replace a Makefile's `CFLAGS ?=` default.
            for (key, value) in [
                (
                    "CFLAGS",
                    self.compose_cflags(user_cflags, ctx, spec, floor_c),
                ),
                (
                    "CXXFLAGS",
                    self.compose_cflags(user_cxxflags, ctx, spec, floor_c),
                ),
                (
                    "LDFLAGS",
                    self.compose_ldflags(user_ldflags, ctx, spec, floor_ld),
                ),
            ] {
                if !value.is_empty() {
                    // For build systems that ignore CFLAGS: `make = ["OPT=$(UR_CFLAGS)"]`.
                    out.push((format!("UR_{key}"), value.clone()));
                    // Deprecated: 10 live common recipes still read URLINUX_* (2026-10-02).
                    out.push((format!("URLINUX_{key}"), value.clone()));
                    out.push((key.into(), value));
                }
            }
            // No UR_/URLINUX_ mirror: those exist so a hand-written Makefile
            // can reach the composed C flags, which has no Rust analogue.
            if spec.inject_rustflags {
                let value = self.compose_rustflags(user_rustflags, ctx);
                if !value.is_empty() {
                    out.push((RUSTFLAGS_KEY.into(), value));
                }
            }
            for (k, v) in &spec.env {
                out.push((k.clone(), subst(v, &ctx.vars).expect("validated template")));
            }
            out.extend(other);
            // Non-flag ops edit the probe default; flag ops were folded
            // into the composition above, so skip them here.
            apply_env_ops(&mut out, env_ops, &folded);
        } else {
            for (k, v) in &spec.env {
                out.push((k.clone(), subst(v, &ctx.vars).expect("validated template")));
            }
            out.extend(extra_env.iter().cloned());
            // No floor/repro composition for this probe: flags are
            // ordinary keys here, so every op edits the probe default.
            apply_env_ops(&mut out, env_ops, &[]);
        }
        out
    }

    /// CFLAGS/CXXFLAGS: repro prepend (if any), then the recipe value or
    /// the repro default tail, then the floor tiers appended last so
    /// they win (a recipe may add to the floor but not relax it).
    fn compose_cflags(
        &self,
        user: Option<EnvValue>,
        ctx: &Ctx,
        spec: &ProbeSpec,
        floor: &[&RawFlagSet],
    ) -> String {
        let mut parts: Vec<String> = Vec::new();
        if spec.inject_repro {
            parts.extend(self.render_list(&self.repro.cflags_prepend, ctx));
        }
        match user {
            Some(EnvValue::Set(u)) => parts.push(u),
            Some(EnvValue::Ops(ops)) => {
                let base = if spec.inject_repro {
                    join_nonempty(&self.render_list(&self.repro.cflags_default, ctx))
                } else {
                    String::new()
                };
                parts.push(apply_ops(&base, &ops));
            }
            None => {
                if spec.inject_repro {
                    parts.extend(self.render_list(&self.repro.cflags_default, ctx));
                }
            }
        }
        for tier in floor {
            parts.extend(self.render_list(&tier.cflags, ctx));
        }
        join_nonempty(&parts)
    }

    fn compose_ldflags(
        &self,
        user: Option<EnvValue>,
        ctx: &Ctx,
        spec: &ProbeSpec,
        floor: &[&RawFlagSet],
    ) -> String {
        let mut parts: Vec<String> = Vec::new();
        if spec.inject_repro || spec.inject_link {
            parts.extend(self.render_list(&self.repro.ldflags_prepend, ctx));
        }
        // LDFLAGS has no repro default tail, so ops edit an empty base
        // (erase is a no-op; prepend/append add tokens). The floor is
        // still appended after and wins.
        match user {
            Some(EnvValue::Set(u)) => parts.push(u),
            Some(EnvValue::Ops(ops)) => parts.push(apply_ops("", &ops)),
            None => {}
        }
        for tier in floor {
            parts.extend(self.render_list(&tier.ldflags, ctx));
        }
        join_nonempty(&parts)
    }

    /// Prepend-first, so a recipe RUSTFLAGS extends the build-id contract instead of dropping it.
    fn compose_rustflags(&self, user: Option<EnvValue>, ctx: &Ctx) -> String {
        let mut parts = self.render_list(&self.repro.rustflags_prepend, ctx);
        match user {
            Some(EnvValue::Set(u)) => parts.push(u),
            Some(EnvValue::Ops(ops)) => parts.push(apply_ops("", &ops)),
            None => {}
        }
        join_nonempty(&parts)
    }

    fn render_list(&self, list: &[String], ctx: &Ctx) -> Vec<String> {
        list.iter()
            .map(|t| subst(t, &ctx.vars).expect("validated template"))
            .collect()
    }
}

struct Ctx {
    vars: BTreeMap<String, String>,
    jobs: u32,
    serial: bool,
    hardening: bool,
    lto: bool,
    arch: String,
    probe_args: Vec<String>,
}

fn is_splat(token: &str) -> bool {
    matches!(
        token,
        "$probe_args"
            | "$probe_args_vars"
            | "$probe_args_files"
            | "$jobs_flag"
            | "$jobs_serial"
    )
}

fn expand_arg(token: &str, ctx: &Ctx) -> Vec<String> {
    match token {
        "$probe_args" => ctx.probe_args.clone(),
        // The make-install propagation rule: VAR=value assignments only.
        "$probe_args_vars" => ctx
            .probe_args
            .iter()
            .filter(|a| !a.starts_with('-') && a.contains('='))
            .cloned()
            .collect(),
        // Makefile selection only, so `make install` runs the same custom makefile.
        "$probe_args_files" => {
            let mut out = Vec::new();
            let mut take_next = false;
            for a in &ctx.probe_args {
                if take_next {
                    out.push(a.clone());
                    take_next = false;
                    continue;
                }
                if a == "-f" || a == "--file" || a == "--makefile" {
                    out.push(a.clone());
                    take_next = true;
                } else if a.starts_with("-f")
                    || a.starts_with("--file=")
                    || a.starts_with("--makefile=")
                {
                    out.push(a.clone());
                }
            }
            out
        }
        "$jobs_flag" => {
            if ctx.serial {
                Vec::new()
            } else {
                vec![format!("-j{}", ctx.jobs)]
            }
        }
        // ninja (meson) is parallel by default; constrain to one job
        // only when serial. Two tokens (`-j 1`), nothing otherwise.
        "$jobs_serial" => {
            if ctx.serial {
                vec!["-j".to_string(), "1".to_string()]
            } else {
                Vec::new()
            }
        }
        _ => vec![subst(token, &ctx.vars).expect("validated template")],
    }
}

enum Piece<'a> {
    Lit(&'a str),
    Var(&'a str),
}

fn for_each_piece<'a>(
    tpl: &'a str,
    mut f: impl FnMut(Piece<'a>) -> Result<(), PolicyError>,
) -> Result<(), PolicyError> {
    let mut rest = tpl;
    while let Some((lit, after)) = rest.split_once('$') {
        f(Piece::Lit(lit))?;
        rest = match after.as_bytes().first() {
            Some(b'$') => {
                f(Piece::Lit("$"))?;
                &after[1..]
            }
            Some(b'{') => {
                let close = after
                    .find('}')
                    .ok_or_else(|| PolicyError::UnterminatedVar(tpl.to_string()))?;
                f(Piece::Var(&after[1..close]))?;
                &after[close + 1..]
            }
            _ => {
                let end = after
                    .bytes()
                    .position(|c| !(c.is_ascii_alphanumeric() || c == b'_'))
                    .unwrap_or(after.len());
                f(Piece::Var(&after[..end]))?;
                &after[end..]
            }
        };
    }
    f(Piece::Lit(rest))
}

fn subst_with(
    tpl: &str,
    vars: &BTreeMap<String, String>,
    value: impl Fn(&str) -> String,
) -> Result<String, PolicyError> {
    let mut out = String::with_capacity(tpl.len());
    for_each_piece(tpl, |p| {
        match p {
            Piece::Lit(s) => out.push_str(s),
            Piece::Var(n) => out.push_str(&value(lookup(n, vars)?)),
        }
        Ok(())
    })?;
    Ok(out)
}

fn subst(tpl: &str, vars: &BTreeMap<String, String>) -> Result<String, PolicyError> {
    subst_with(tpl, vars, str::to_string)
}

// A wrapper is unquoted shell text, so each value is single-quoted.
fn subst_quoted(tpl: &str, vars: &BTreeMap<String, String>) -> Result<String, PolicyError> {
    subst_with(tpl, vars, shell_single_quote)
}

fn lookup<'a>(name: &str, vars: &'a BTreeMap<String, String>) -> Result<&'a str, PolicyError> {
    vars.get(name)
        .map(|s| s.as_str())
        .ok_or_else(|| PolicyError::UnknownVar(name.to_string()))
}

fn check_vars(tpl: &str, known: &[&str]) -> Result<(), PolicyError> {
    for_each_piece(tpl, |p| match p {
        Piece::Var(n) if !known.contains(&n) => Err(PolicyError::UnknownVar(n.to_string())),
        _ => Ok(()),
    })
}

/// `order` must name exactly the `[probe.*]` tables, or the winner is undefined.
fn validate_order(
    order: &[String],
    probes: &BTreeMap<String, ProbeSpec>,
) -> Result<(), PolicyError> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for name in order {
        if name.is_empty() {
            return Err(PolicyError::OrderNameEmpty);
        }
        if !seen.insert(name.as_str()) {
            return Err(PolicyError::OrderDuplicate(name.clone()));
        }
        if !probes.contains_key(name) {
            return Err(PolicyError::OrderUnknownProbe(name.clone()));
        }
    }
    for name in probes.keys() {
        if !seen.contains(name.as_str()) {
            return Err(PolicyError::ProbeUnranked(name.clone()));
        }
    }
    Ok(())
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    hex::encode(h.finalize())
}

/// Ops on these fold into compose_cflags/compose_ldflags, not the generic pass.
const FLAG_KEYS: [&str; 3] = ["CFLAGS", "CXXFLAGS", "LDFLAGS"];

/// Folded only for a probe that opts in via inject_rustflags.
const RUSTFLAGS_KEY: &str = "RUSTFLAGS";

/// Each op edits its inherited value and replaces every prior entry for that key; `skip` keys are left alone.
fn apply_env_ops(out: &mut Vec<(String, String)>, env_ops: &[(String, EnvOps)], skip: &[&str]) {
    for (key, ops) in env_ops {
        if skip.contains(&key.as_str()) {
            continue;
        }
        let base = out
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let composed = apply_ops(&base, ops);
        out.retain(|(k, _)| k != key);
        out.push((key.clone(), composed));
    }
}

/// Edit a whitespace-separated token list: erase matching whole tokens,
/// then prepend, then append. Fixed order, regardless of TOML key order.
/// Token matching is exact -- `erase = "-g"` drops `-g` and leaves
/// `-g3`/`-ggdb` untouched.
fn apply_ops(base: &str, ops: &EnvOps) -> String {
    let mut tokens: Vec<String> = base.split_whitespace().map(str::to_string).collect();
    if let Some(erase) = &ops.erase {
        let drop: Vec<&str> = erase.split_whitespace().collect();
        tokens.retain(|t| !drop.contains(&t.as_str()));
    }
    if let Some(prepend) = &ops.prepend {
        let mut pre: Vec<String> = prepend.split_whitespace().map(str::to_string).collect();
        pre.append(&mut tokens);
        tokens = pre;
    }
    if let Some(append) = &ops.append {
        tokens.extend(append.split_whitespace().map(str::to_string));
    }
    tokens.join(" ")
}

fn join_nonempty(parts: &[String]) -> String {
    parts
        .iter()
        .filter(|p| !p.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Single-quote `s` for /bin/sh, escaping embedded single quotes via
/// the classic `'\''` pattern. Safe for any byte sequence.
fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
schema_version = 1
order = ["demo"]
[tuning]
jobs = 4
[probe.demo]
phases = ["build"]
[probe.demo.build]
command = "/usr/bin/make"
args = ["$jobs_flag"]
"#;

    fn vars() -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("prefix".into(), "/usr".into());
        m.insert("libdir".into(), "lib".into());
        m
    }

    #[test]
    fn builtin_parses_and_has_converted_probes() {
        let p = ProbePolicy::builtin();
        assert!(p.probes.contains_key("autotools"));
        assert!(p.probes.contains_key("make"));
        assert_eq!(p.jobs, 4);
    }

    #[test]
    fn builtin_order_ranks_every_probe_table() {
        let p = ProbePolicy::builtin();
        let ranked: BTreeSet<&str> = p.probe_order().iter().map(|s| s.as_str()).collect();
        let tables: BTreeSet<&str> = p.probes.keys().map(|s| s.as_str()).collect();
        assert_eq!(ranked, tables);
        assert_eq!(
            p.probe_order(),
            [
                "gem", "cargo", "meson", "cmake", "autotools", "go", "perl", "pep517",
                "setuptools", "gradle", "maven", "yarn", "npm", "make",
            ]
        );
    }

    #[test]
    fn order_with_unranked_probe_table_rejected() {
        // A second probe table that `order` does not mention.
        let bad = MINIMAL.replace(
            "[probe.demo]\nphases = [\"build\"]",
            "[probe.extra]\nphases = [\"build\"]\n[probe.extra.build]\ncommand = \"/bin/true\"\n[probe.demo]\nphases = [\"build\"]",
        );
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::ProbeUnranked(p)) if p == "extra"
        ));
    }

    #[test]
    fn order_naming_nonexistent_probe_rejected() {
        let bad = MINIMAL.replace("order = [\"demo\"]", "order = [\"demo\", \"ghost\"]");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::OrderUnknownProbe(p)) if p == "ghost"
        ));
    }

    #[test]
    fn order_duplicate_entry_rejected() {
        let bad = MINIMAL.replace("order = [\"demo\"]", "order = [\"demo\", \"demo\"]");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::OrderDuplicate(p)) if p == "demo"
        ));
    }

    #[test]
    fn order_empty_name_rejected() {
        let bad = MINIMAL.replace("order = [\"demo\"]", "order = [\"\", \"demo\"]");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::OrderNameEmpty)
        ));
    }

    #[test]
    fn order_absent_with_probe_table_rejected() {
        // No `order` at all but a probe table present -> the table is
        // unranked, so completeness fails (empty order is not a license
        // to skip precedence).
        let bad = MINIMAL.replace("order = [\"demo\"]\n", "");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::ProbeUnranked(p)) if p == "demo"
        ));
    }

    #[test]
    fn fingerprint_is_stable_and_matches_builtin() {
        // Provenance stamp: same source text -> same hash; builtin is
        // exactly parse(DEFAULT_PROBES_TOML). (No set_active here -- it
        // would pollute the process-global ACTIVE for sibling tests.)
        let a = ProbePolicy::parse(DEFAULT_PROBES_TOML).unwrap();
        assert_eq!(a.fingerprint(), ProbePolicy::builtin().fingerprint());
        assert_eq!(a.fingerprint().len(), 64);
        let b = ProbePolicy::parse(MINIMAL).unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn source_text_is_the_bytes_the_fingerprint_hashes() {
        let a = ProbePolicy::parse(MINIMAL).unwrap();
        assert_eq!(a.source_text(), MINIMAL);
        // Round-trip: the retained text re-parses to the same policy, which
        // is what makes publishing it a faithful record of the build.
        let b = ProbePolicy::parse(a.source_text()).unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn is_builtin_tracks_content_not_provenance_of_the_load() {
        assert!(ProbePolicy::parse(DEFAULT_PROBES_TOML).unwrap().is_builtin());
        assert!(ProbePolicy::builtin().is_builtin());
        assert!(!ProbePolicy::parse(MINIMAL).unwrap().is_builtin());
    }

    /// A file whose bytes equal the default is builtin-equal: it needs no
    /// policies/<sha> blob and records no probe_policy_sha256, exactly like a
    /// clone with no probes.toml at all.
    #[test]
    fn a_file_equal_to_the_default_is_builtin() {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("probes.toml");
        std::fs::write(&path, DEFAULT_PROBES_TOML).unwrap();
        assert!(ProbePolicy::load(&path).unwrap().is_builtin());
    }

    #[test]
    fn active_defaults_to_builtin_when_unset() {
        assert_eq!(
            ProbePolicy::active().fingerprint(),
            ProbePolicy::builtin().fingerprint()
        );
    }

    #[test]
    fn load_reads_and_parses_a_file() {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("probes.toml");
        std::fs::write(&path, DEFAULT_PROBES_TOML).unwrap();
        let p = ProbePolicy::load(&path).unwrap();
        assert_eq!(p.fingerprint(), ProbePolicy::builtin().fingerprint());
    }

    #[test]
    fn load_missing_file_is_read_error() {
        let td = tempfile::tempdir().unwrap();
        let missing = td.path().join("nope.toml");
        assert!(matches!(
            ProbePolicy::load(&missing),
            Err(PolicyError::Read(_, _))
        ));
    }

    #[test]
    fn schema_version_mismatch_rejected() {
        let bad = MINIMAL.replace("schema_version = 1", "schema_version = 2");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::SchemaVersion(2))
        ));
    }

    #[test]
    fn reserved_var_in_vars_rejected() {
        let bad = format!("{MINIMAL}\n[vars]\nstaging = \"/nope\"\n");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::ReservedVar(v)) if v == "staging"
        ));
    }

    #[test]
    fn unknown_var_in_template_rejected() {
        let bad = MINIMAL.replace("\"$jobs_flag\"", "\"--root=$bogus\"");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::UnknownVar(v)) if v == "bogus"
        ));
    }

    #[test]
    fn unknown_phase_kind_rejected() {
        let bad = MINIMAL.replace("phases = [\"build\"]", "phases = [\"frobnicate\"]");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::UnknownPhase { .. })
        ));
    }

    #[test]
    fn phase_listed_without_table_rejected() {
        let bad = MINIMAL.replace("phases = [\"build\"]", "phases = [\"build\", \"install\"]");
        assert!(matches!(
            ProbePolicy::parse(&bad),
            Err(PolicyError::MissingPhaseTable { phase, .. }) if phase == "install"
        ));
    }

    #[test]
    fn unknown_field_rejected() {
        let bad = format!("{MINIMAL}\nbogus_top_level = true\n");
        assert!(matches!(ProbePolicy::parse(&bad), Err(PolicyError::Parse(_))));
    }

    #[test]
    fn subst_handles_braces_and_dollar_escape() {
        let v = vars();
        assert_eq!(subst("$prefix/$libdir", &v).unwrap(), "/usr/lib");
        assert_eq!(subst("${prefix}-x", &v).unwrap(), "/usr-x");
        assert_eq!(subst("a$$b", &v).unwrap(), "a$b");
        assert!(matches!(
            subst("$missing", &v),
            Err(PolicyError::UnknownVar(_))
        ));
    }

    #[test]
    fn the_three_scanners_tokenize_identically() {
        let v = vars();
        let known = ["prefix", "libdir"];
        let ok = [
            ("plain", "plain", "plain"),
            ("a$$b", "a$b", "a$b"),
            ("${prefix}x", "/usrx", "'/usr'x"),
            ("$libdir-y", "lib-y", "'lib'-y"),
            ("\u{e9}$prefix/\u{e9}", "\u{e9}/usr/\u{e9}", "\u{e9}'/usr'/\u{e9}"),
        ];
        for (tpl, raw, quoted) in ok {
            assert_eq!(subst(tpl, &v).unwrap(), raw, "{tpl}");
            assert_eq!(subst_quoted(tpl, &v).unwrap(), quoted, "{tpl}");
            check_vars(tpl, &known).unwrap();
        }
        for tpl in ["$nope", "${nope}", "x$", "$-"] {
            assert!(matches!(subst(tpl, &v), Err(PolicyError::UnknownVar(_))), "{tpl}");
            assert!(matches!(subst_quoted(tpl, &v), Err(PolicyError::UnknownVar(_))), "{tpl}");
            assert!(matches!(check_vars(tpl, &known), Err(PolicyError::UnknownVar(_))), "{tpl}");
        }
        for tpl in ["${prefix", "a${", "$prefix ${libdir"] {
            assert!(matches!(subst(tpl, &v), Err(PolicyError::UnterminatedVar(_))), "{tpl}");
            assert!(matches!(subst_quoted(tpl, &v), Err(PolicyError::UnterminatedVar(_))), "{tpl}");
            assert!(matches!(check_vars(tpl, &known), Err(PolicyError::UnterminatedVar(_))), "{tpl}");
        }
    }

    #[test]
    fn unterminated_brace_in_a_policy_template_fails_the_load() {
        let bad = MINIMAL.replacen("[tuning]", "[env.always]\nX = \"${prefix\"\n[tuning]", 1);
        assert!(matches!(ProbePolicy::parse(&bad), Err(PolicyError::UnterminatedVar(_))));
    }

    #[test]
    fn subst_quoted_shell_quotes_each_value() {
        let v = vars();
        assert_eq!(
            subst_quoted("cd $prefix", &v).unwrap(),
            "cd '/usr'"
        );
    }

    #[test]
    fn subst_quoted_handles_braces_and_escape() {
        let v = vars();
        // ${name} braced form.
        assert_eq!(subst_quoted("-L${libdir}", &v).unwrap(), "-L'lib'");
        // $$ is a literal dollar, not a variable reference.
        assert_eq!(subst_quoted("price=$$5", &v).unwrap(), "price=$5");
        // Both forms in one template.
        assert_eq!(
            subst_quoted("${prefix}/$libdir", &v).unwrap(),
            "'/usr'/'lib'"
        );
    }

    #[test]
    fn check_vars_accepts_known_and_rejects_unknown() {
        // Braced + bare + escaped, all naming known vars: Ok.
        check_vars("${prefix} $libdir $$literal", &["prefix", "libdir"]).unwrap();
        // A braced unknown var is reported.
        assert!(matches!(
            check_vars("${nope}", &["prefix"]),
            Err(PolicyError::UnknownVar(v)) if v == "nope"
        ));
        // A bare unknown var is reported.
        assert!(matches!(
            check_vars("$nope", &["prefix"]),
            Err(PolicyError::UnknownVar(v)) if v == "nope"
        ));
    }

    #[test]
    fn jobs_accessor_returns_the_tuning_value() {
        let p = ProbePolicy::parse(MINIMAL).unwrap();
        assert_eq!(p.jobs(), 4);
    }

    #[test]
    fn check_in_phases_is_rejected() {
        let r = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["demo"]
[tuning]
jobs = 4
[probe.demo]
phases = ["build", "check"]
[probe.demo.build]
command = "/usr/bin/make"
[probe.demo.check]
command = "/usr/bin/make"
args = ["check"]
"#,
        );
        assert!(matches!(r, Err(PolicyError::CheckInPhases(p)) if p == "demo"));
    }

    fn check_env() -> crate::probe::BuildEnv {
        crate::probe::BuildEnv {
            extra_env: vec![],
            env_ops: vec![],
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "x86_64".into(),
            staging: std::path::PathBuf::from("/staging"),
            sysroot: None,
            probe_args: vec![],
            libdir: "lib".into(),
            serial: false,
            hardening: false,
            lto: false,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
            rust_declared_deps: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn check_phase_for_renders_builtin_autotools_make_check() {
        use std::path::PathBuf;
        let policy = ProbePolicy::builtin();
        let cmd = policy
            .check_phase_for("autotools", &PathBuf::from("/src"), &check_env())
            .expect("autotools declares a check command");
        assert_eq!(cmd.program.to_string_lossy(), "/usr/bin/make");
        assert_eq!(cmd.args, vec!["check".to_string()]);
        // Rendered out-of-tree, like the build/install phases.
        assert_eq!(cmd.cwd.as_deref(), Some(std::path::Path::new("/src/build")));
    }

    #[test]
    fn check_phase_for_is_none_when_probe_declares_no_check() {
        use std::path::PathBuf;
        // `go` ships no [probe.go.check] table -> no autobuilder-runnable
        // suite, so check_phase_for yields None (recorded as no-suite).
        let policy = ProbePolicy::builtin();
        assert!(
            policy
                .check_phase_for("go", &PathBuf::from("/src"), &check_env())
                .is_none()
        );
    }

    #[test]
    fn check_phase_for_is_none_for_undefined_probe() {
        use std::path::PathBuf;
        let policy = ProbePolicy::builtin();
        assert!(
            policy
                .check_phase_for("not-a-probe", &PathBuf::from("/src"), &check_env())
                .is_none()
        );
    }

    #[test]
    fn render_check_override_inherits_probe_build_dir_cwd() {
        use std::path::{Path, PathBuf};
        // An override with no explicit cwd inherits the autotools check
        // phase's cwd ($build_dir), so `make -C test check` reaches the
        // out-of-tree build tree rather than the source root.
        let policy = ProbePolicy::builtin();
        let cmd = policy.render_check_override(
            "autotools",
            "/usr/bin/make",
            &["-C".to_string(), "test".to_string(), "check".to_string()],
            None,
            &PathBuf::from("/src"),
            &check_env(),
        );
        assert_eq!(cmd.program.to_string_lossy(), "/usr/bin/make");
        assert_eq!(
            cmd.args,
            vec!["-C".to_string(), "test".to_string(), "check".to_string()]
        );
        assert_eq!(cmd.cwd.as_deref(), Some(Path::new("/src/build")));
    }

    #[test]
    fn render_check_override_explicit_cwd_wins_and_substitutes() {
        use std::path::{Path, PathBuf};
        let policy = ProbePolicy::builtin();
        let cmd = policy.render_check_override(
            "autotools",
            "/usr/bin/make",
            &["check".to_string()],
            Some("$build_dir/test"),
            &PathBuf::from("/src"),
            &check_env(),
        );
        assert_eq!(cmd.cwd.as_deref(), Some(Path::new("/src/build/test")));
    }

    #[test]
    fn render_check_override_unknown_cwd_var_fails_the_check_not_the_render() {
        use std::path::PathBuf;
        let policy = ProbePolicy::builtin();
        let err = policy
            .try_render_check_override(
                "autotools",
                "/usr/bin/make",
                &["check".to_string()],
                Some("$builddir"),
                &PathBuf::from("/src"),
                &check_env(),
            )
            .unwrap_err();
        assert_eq!(err, "unknown variable `$builddir` in [check].cwd");
        let cmd = policy.render_check_override(
            "autotools",
            "/usr/bin/make",
            &["check".to_string()],
            Some("$builddir"),
            &PathBuf::from("/src"),
            &check_env(),
        );
        assert_eq!(cmd.program.to_string_lossy(), "/bin/sh");
        assert_eq!(
            cmd.args.last().map(String::as_str),
            Some("check not run: unknown variable `$builddir` in [check].cwd")
        );
        assert!(cmd.cwd.is_none());
        let out = std::process::Command::new(&cmd.program).args(&cmd.args).output().unwrap();
        assert!(!out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "check not run: unknown variable `$builddir` in [check].cwd\n"
        );
        let r = crate::check_parse::classify("autotools", &out.stdout, &out.stderr, false, false);
        assert_eq!(r.status, crate::CheckStatus::FailedToRun);
    }

    #[test]
    fn render_check_override_no_probe_check_leaves_cwd_unset() {
        use std::path::PathBuf;
        // `go` declares no [probe.go.check] table, so with no explicit cwd
        // there is nothing to inherit; the command runs in the default
        // working dir (cwd unset).
        let policy = ProbePolicy::builtin();
        let cmd = policy.render_check_override(
            "go",
            "/usr/bin/make",
            &["test".to_string()],
            None,
            &PathBuf::from("/src"),
            &check_env(),
        );
        assert_eq!(cmd.args, vec!["test".to_string()]);
        assert!(cmd.cwd.is_none());
    }

    #[test]
    fn check_phase_is_not_in_the_build_plan() {
        use std::path::PathBuf;
        // The check command must NOT leak into the fatal phase loop: the
        // builtin autotools plan is configure/build/install only.
        let policy = ProbePolicy::builtin();
        let plan = policy.build_plan_for("autotools", &PathBuf::from("/src"), &check_env());
        assert!(
            !plan.phases.iter().any(|p| matches!(p, Phase::Check(_))),
            "check must run post-gate, never as a build phase"
        );
    }

    #[test]
    fn floor_only_probe_still_composes_cflags() {
        use crate::probe::BuildEnv;
        use std::path::PathBuf;
        // inject_floor with inject_repro = false and hardening off: only
        // the baseline is present. compose_env must still take the
        // flag-composition branch (the second `||`), not pass extra_env
        // through untouched.
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["floory"]
[tuning]
jobs = 4
[env.baseline.x86_64]
cflags = ["-march=x86-64-v2"]
[probe.floory]
phases = ["build"]
inject_floor = true
inject_repro = false
[probe.floory.build]
command = "/usr/bin/make"
"#,
        )
        .unwrap();
        let env = BuildEnv {
            extra_env: vec![],
            env_ops: vec![],
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "x86_64".into(),
            staging: PathBuf::from("/staging"),
            sysroot: None,
            probe_args: vec![],
            libdir: "lib".into(),
            serial: false,
            hardening: false,
            lto: false,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
            rust_declared_deps: std::collections::BTreeMap::new(),
        };
        let plan = policy.build_plan_for("floory", &PathBuf::from("/src"), &env);
        let cflags = plan.env.iter().find(|(k, _)| k == "CFLAGS");
        assert_eq!(
            cflags.map(|(_, v)| v.as_str()),
            Some("-march=x86-64-v2"),
            "baseline-only probe must still emit a composed CFLAGS"
        );
    }

    fn make_env(env: &BuildEnv) -> Vec<(String, String)> {
        use std::path::PathBuf;
        ProbePolicy::builtin()
            .build_plan_for("make", &PathBuf::from("/src"), env)
            .env
    }

    fn lookup(env: &[(String, String)], key: &str) -> Option<String> {
        env.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }

    fn cargo_env(env: &BuildEnv) -> Vec<(String, String)> {
        use std::path::PathBuf;
        ProbePolicy::builtin()
            .build_plan_for("cargo", &PathBuf::from("/src"), env)
            .env
    }

    #[test]
    fn cargo_probe_exports_the_build_id_rustflag() {
        // rustc passes no --build-id of its own, so without this every Rust
        // binary ships with no .note.gnu.build-id: no .build-id symlink, and
        // gdb's build-id lookup path dead for the whole package. sha1 is
        // content-derived, so it survives the reproducibility gate; uuid
        // would not, and must never appear here.
        let rustflags =
            lookup(&cargo_env(&base_env()), "RUSTFLAGS").expect("cargo probe must set RUSTFLAGS");
        assert_eq!(rustflags, "-C link-arg=-Wl,--build-id=sha1");
        assert!(!rustflags.contains("uuid"));
    }

    #[test]
    fn a_recipe_rustflags_extends_the_build_id_prepend_rather_than_replacing_it() {
        // The whole point of composing RUSTFLAGS rather than letting the
        // recipe own the variable: a recipe that sets -C target-cpu must not
        // silently un-do the build-id, the way a bare env var would.
        let mut env = base_env();
        env.extra_env = vec![("RUSTFLAGS".into(), "-C target-cpu=x86-64-v3".into())];
        let rustflags = lookup(&cargo_env(&env), "RUSTFLAGS").expect("RUSTFLAGS present");
        assert_eq!(
            rustflags,
            "-C link-arg=-Wl,--build-id=sha1 -C target-cpu=x86-64-v3"
        );
        // ... and exactly once, not duplicated through the generic passthrough.
        assert_eq!(
            cargo_env(&env).iter().filter(|(k, _)| k == "RUSTFLAGS").count(),
            1
        );
    }

    #[test]
    fn a_recipe_rustflags_ops_table_edits_the_composed_value() {
        let mut env = base_env();
        env.env_ops = vec![(
            "RUSTFLAGS".into(),
            EnvOps {
                append: Some("-C debuginfo=2".into()),
                ..Default::default()
            },
        )];
        let rustflags = lookup(&cargo_env(&env), "RUSTFLAGS").expect("RUSTFLAGS present");
        assert_eq!(
            rustflags,
            "-C link-arg=-Wl,--build-id=sha1 -C debuginfo=2"
        );
    }

    #[test]
    fn a_probe_without_inject_rustflags_leaves_a_recipe_rustflags_alone() {
        // RUSTFLAGS is folded into the composition only for the probes that
        // opt in. For any other probe it stays an ordinary env key -- folding
        // it unconditionally would swallow a recipe's value on, say, a meson
        // package that builds a Rust subproject.
        let mut env = base_env();
        env.extra_env = vec![("RUSTFLAGS".into(), "-C opt-level=z".into())];
        let out = make_env(&env);
        assert_eq!(lookup(&out, "RUSTFLAGS").as_deref(), Some("-C opt-level=z"));
    }

    #[test]
    fn a_probe_without_inject_rustflags_exports_no_rustflags() {
        assert_eq!(lookup(&make_env(&base_env()), "RUSTFLAGS"), None);
    }

    #[test]
    fn package_identity_is_exported_to_every_build() {
        // [env.always], so it does not depend on the probe opting in.
        let out = make_env(&base_env());
        assert_eq!(lookup(&out, "DISTRO_PKG_NAME").as_deref(), Some("demo"));
        assert_eq!(lookup(&out, "DISTRO_PKG_VERSION").as_deref(), Some("1.0"));
        assert_eq!(lookup(&out, "DISTRO_PKG_RELEASE").as_deref(), Some("1"));
    }

    #[test]
    fn package_identity_tracks_a_release_bump() {
        // The whole point: a release-only bump must be visible to the
        // build, so a package can bake it into an artifact its consumers
        // key on. SOURCE_DATE_EPOCH moves too, but it is a hash -- a
        // build cannot read the release back out of it.
        let mut env = base_env();
        env.pkg_release = "2".into();
        assert_eq!(
            lookup(&make_env(&env), "DISTRO_PKG_RELEASE").as_deref(),
            Some("2")
        );
    }

    #[test]
    fn package_identity_reaches_a_probe_that_injects_nothing() {
        // compose_env has two arms; the no-injection arm is the one a
        // policy-only probe takes, and env_always rides both.
        let env = base_env();
        let out = ProbePolicy::builtin()
            .build_plan_for("go", &std::path::PathBuf::from("/src"), &env)
            .env;
        assert_eq!(lookup(&out, "DISTRO_PKG_NAME").as_deref(), Some("demo"));
    }

    #[test]
    fn goamd64_reaches_every_probe_not_just_the_go_one() {
        // Go reads no CFLAGS, so the ISA floor can only reach it through
        // the environment. [probe.go.env] would be the obvious home and
        // is the wrong one: podman drives `go build` from a Makefile
        // under the make probe and would stay at v1.
        assert_eq!(
            lookup(&make_env(&base_env()), "GOAMD64").as_deref(),
            Some("v2")
        );
        for probe in ["go", "cargo", "cmake", "meson"] {
            let out = ProbePolicy::builtin()
                .build_plan_for(probe, &std::path::PathBuf::from("/src"), &base_env())
                .env;
            assert_eq!(
                lookup(&out, "GOAMD64").as_deref(),
                Some("v2"),
                "probe {probe} lost GOAMD64"
            );
        }
    }

    #[test]
    fn composed_flags_are_mirrored_under_ur_names() {
        // The mirror is what lets a recipe hand the floor to a build
        // system that ignores CFLAGS, without restating the floor.
        let env = make_env(&base_env());
        for key in ["CFLAGS", "CXXFLAGS", "LDFLAGS"] {
            assert_eq!(
                lookup(&env, &format!("UR_{key}")),
                lookup(&env, key),
                "UR_{key} must mirror {key}: {env:?}"
            );
            assert!(lookup(&env, key).is_some(), "{key} absent: {env:?}");
        }
    }

    #[test]
    fn no_mirror_without_a_composed_value() {
        // An inject_link probe composes no CFLAGS, so neither the real
        // variable nor its mirror is exported.
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["linky"]
[tuning]
jobs = 4
[env.repro]
ldflags_prepend = ["-Wl,--build-id=sha1"]
[probe.linky]
phases = ["build"]
inject_link = true
[probe.linky.build]
command = "/usr/bin/make"
"#,
        )
        .unwrap();
        let plan = policy.build_plan_for("linky", &std::path::PathBuf::from("/src"), &base_env());
        assert_eq!(lookup(&plan.env, "UR_CFLAGS"), None, "{:?}", plan.env);
        assert_eq!(
            lookup(&plan.env, "UR_LDFLAGS").as_deref(),
            Some("-Wl,--build-id=sha1"),
            "{:?}",
            plan.env
        );
    }

    #[test]
    fn make_probe_takes_the_full_floor() {
        // make is an inject_repro + inject_floor probe: it takes the
        // same compile and link floor as the configure-driven probes.
        // A Makefile's own `CFLAGS +=` additions still append on top of
        // the injected value; only its `?=` default is replaced.
        let env = make_env(&base_env());
        let cflags = lookup(&env, "CFLAGS").expect("make probe must export CFLAGS");
        for token in [
            "-frandom-seed=demo-1.0",
            "-O2",
            "-march=x86-64-v2",
            "-D_FORTIFY_SOURCE=3",
            "-fstack-protector-strong",
            "-fcf-protection=full",
        ] {
            assert!(cflags.contains(token), "CFLAGS missing {token}: {cflags}");
        }
        let ldflags = lookup(&env, "LDFLAGS").expect("make probe must export LDFLAGS");
        assert!(
            ldflags.contains("-Wl,--build-id=sha1")
                && ldflags.contains("-Wl,-z,relro")
                && ldflags.contains("-Wl,-z,now"),
            "LDFLAGS: {ldflags}"
        );
    }

    #[test]
    fn inject_link_alone_takes_the_link_half_only() {
        // No shipped probe sets inject_link on its own today (make took
        // the full floor once its cohort was audited), so the knob's
        // contract is pinned here against a synthetic policy: link flags
        // in, compile flags untouched.
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["linky"]
[tuning]
jobs = 4
[env.repro]
ldflags_prepend = ["-Wl,--build-id=sha1"]
cflags_default = ["-g", "-O2"]
[env.baseline.x86_64]
cflags = ["-march=x86-64-v2"]
[env.hardening.x86_64]
cflags = ["-D_FORTIFY_SOURCE=3"]
ldflags = ["-Wl,-z,now"]
[probe.linky]
phases = ["build"]
inject_link = true
[probe.linky.build]
command = "/usr/bin/make"
"#,
        )
        .unwrap();
        let plan = policy.build_plan_for("linky", &std::path::PathBuf::from("/src"), &base_env());
        assert_eq!(
            lookup(&plan.env, "LDFLAGS").as_deref(),
            Some("-Wl,--build-id=sha1 -Wl,-z,now"),
            "env: {:?}",
            plan.env
        );
        assert_eq!(lookup(&plan.env, "CFLAGS"), None, "env: {:?}", plan.env);
        assert_eq!(lookup(&plan.env, "CXXFLAGS"), None, "env: {:?}", plan.env);
    }

    #[test]
    fn the_floor_carries_no_cet_report_gate() {
        // cet-report is a report, and a package that links a
        // deliberately CET-free object with -Wl,--fatal-warnings turns
        // it into a failed link -- systemd's sd-boot does exactly that
        // (-fcf-protection=none plus --fatal-warnings), and this tier
        // is the one a recipe may not relax. The gate belongs in a
        // post-link ELF assertion instead.
        let env = make_env(&base_env());
        let ldflags = lookup(&env, "LDFLAGS").expect("LDFLAGS present");
        assert!(!ldflags.contains("cet-report"), "ldflags: {ldflags}");
    }

    #[test]
    fn make_probe_link_floor_omits_hardening_on_opt_out() {
        // `[build] hardening = false` drops relro/now, but the build-id
        // is a reproducibility concern, not a security one, so it stays.
        let mut base = base_env();
        base.hardening = false;
        let env = make_env(&base);
        let ldflags = lookup(&env, "LDFLAGS").expect("build-id survives the hardening opt-out");
        assert_eq!(
            ldflags,
            "-Wl,--build-id=sha1 -Wl,--hash-style=gnu -Wl,-z,pack-relative-relocs",
            "env: {env:?}"
        );
    }

    #[test]
    fn make_probe_appends_link_floor_after_recipe_ldflags() {
        // A recipe LDFLAGS sits between the repro prepend and the
        // floor, exactly as it does for the inject_floor probes -- the
        // recipe extends the floor, never relaxes it. Baseline link
        // posture (gnu hash, RELR) lands with the rest of the floor,
        // after the recipe's own tokens.
        let mut base = base_env();
        base.extra_env = vec![("LDFLAGS".into(), "-L/opt/lib".into())];
        let env = make_env(&base);
        let ldflags = lookup(&env, "LDFLAGS").expect("LDFLAGS present");
        assert_eq!(
            ldflags,
            "-Wl,--build-id=sha1 -L/opt/lib -Wl,--hash-style=gnu -Wl,-z,pack-relative-relocs -Wl,-z,relro -Wl,-z,now",
            "env: {env:?}"
        );
    }

    #[test]
    fn make_probe_recipe_cflags_keeps_the_floor_appended_after() {
        // A recipe CFLAGS shadows the repro default tail but never the
        // floor: baseline + hardening still ride last, so a recipe can
        // add to the floor but not relax it.
        let mut base = base_env();
        base.extra_env = vec![("CFLAGS".into(), "-std=gnu89".into())];
        let cflags = lookup(&make_env(&base), "CFLAGS").expect("CFLAGS present");
        assert!(cflags.contains("-std=gnu89"), "{cflags}");
        assert!(cflags.contains("-march=x86-64-v2"), "{cflags}");
        assert!(cflags.contains("-D_FORTIFY_SOURCE=3"), "{cflags}");
        assert!(
            !cflags.contains("-O2"),
            "recipe CFLAGS should shadow the repro default tail: {cflags}"
        );
    }

    #[test]
    fn inject_link_probe_exports_nothing_when_policy_has_no_flags() {
        // The guard in isolation: inject_link opens the composition
        // branch, but a policy with no repro prepend and no hardening
        // block for the arch composes every flag var empty -- and an
        // empty composition must export no variable at all.
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["linky"]
[tuning]
jobs = 4
[probe.linky]
phases = ["build"]
inject_link = true
[probe.linky.build]
command = "/usr/bin/make"
"#,
        )
        .unwrap();
        let plan = policy.build_plan_for("linky", &std::path::PathBuf::from("/src"), &base_env());
        for key in ["CFLAGS", "CXXFLAGS", "LDFLAGS"] {
            assert_eq!(lookup(&plan.env, key), None, "{key} in {:?}", plan.env);
        }
    }

    #[test]
    fn jobs_flag_splat_respects_serial() {
        let serial = Ctx {
            vars: BTreeMap::new(),
            jobs: 4,
            serial: true,
            hardening: false,
            lto: false,
            arch: "x86_64".into(),
            probe_args: vec![],
        };
        assert!(expand_arg("$jobs_flag", &serial).is_empty());
        let parallel = Ctx { serial: false, ..serial_clone(4) };
        assert_eq!(expand_arg("$jobs_flag", &parallel), vec!["-j4".to_string()]);
    }

    #[test]
    fn build_plan_for_applies_hardening_and_honors_opt_out() {
        use crate::probe::BuildEnv;
        use std::path::PathBuf;
        let mk = |hardening: bool| BuildEnv {
            extra_env: vec![],
            env_ops: vec![],
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "x86_64".into(),
            staging: PathBuf::from("/staging"),
            sysroot: None,
            probe_args: vec![],
            libdir: "lib".into(),
            serial: false,
            hardening,
            lto: false,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
            rust_declared_deps: std::collections::BTreeMap::new(),
        };
        let cflags = |env: &BuildEnv| {
            ProbePolicy::builtin()
                .build_plan_for("autotools", &PathBuf::from("/src"), env)
                .env
                .into_iter()
                .find(|(k, _)| k == "CFLAGS")
                .unwrap()
                .1
        };
        assert!(cflags(&mk(true)).contains("-fstack-protector-strong"));
        // Opt-out drops the security floor but KEEPS the ISA/opt
        // baseline and the AND-merged link contract -- the toolchain
        // core still builds for x86-64-v2 and still emits the CET
        // property its crt files hand to every other package.
        let off = cflags(&mk(false));
        assert!(!off.contains("-fstack-protector-strong"));
        assert!(off.contains("-march=x86-64-v2"));
        assert_eq!(
            off,
            "-fmacro-prefix-map=/src=. -frandom-seed=demo-1.0 -g -O2 -march=x86-64-v2 -mtune=generic -fno-semantic-interposition -fcf-protection=full"
        );
    }

    #[test]
    fn lto_tier_is_opt_in_and_rides_after_hardening() {
        use std::path::PathBuf;
        let flags = |lto: bool, hardening: bool, key: &str| -> String {
            let mut env = base_env();
            env.lto = lto;
            env.hardening = hardening;
            let plan = ProbePolicy::builtin().build_plan_for("cmake", &PathBuf::from("/src"), &env);
            lookup(&plan.env, key).unwrap()
        };
        for key in ["CFLAGS", "CXXFLAGS", "LDFLAGS", "UR_CFLAGS"] {
            assert!(!flags(false, true, key).contains("-flto"), "{key}");
        }
        assert!(flags(true, true, "CFLAGS").ends_with(
            "-fstack-clash-protection -flto=auto -ffat-lto-objects"
        ));
        assert!(flags(true, true, "CXXFLAGS").ends_with("-flto=auto -ffat-lto-objects"));
        assert!(flags(true, true, "LDFLAGS").ends_with("-Wl,-z,now -flto=auto"));
        // Independent of the hardening opt-out.
        let off = flags(true, false, "CFLAGS");
        assert!(off.ends_with("-fcf-protection=full -flto=auto -ffat-lto-objects"), "{off}");
    }

    #[test]
    fn lto_tier_reaches_the_make_probe() {
        let mut base = base_env();
        base.lto = true;
        let env = make_env(&base);
        assert!(lookup(&env, "LDFLAGS").unwrap().ends_with(" -flto=auto"));
        assert!(lookup(&env, "UR_CFLAGS").unwrap().ends_with(" -flto=auto -ffat-lto-objects"));
    }

    #[test]
    fn lto_tier_is_arch_keyed() {
        use std::path::PathBuf;
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["autotools"]
[tuning]
jobs = 4
[env.lto.x86_64]
cflags = ["-flto=$jobs"]
ldflags = ["-flto=$jobs"]
[probe.autotools]
phases = ["build"]
inject_floor = true
[probe.autotools.build]
command = "/usr/bin/make"
"#,
        )
        .unwrap();
        let mut env = base_env();
        env.lto = true;
        let cflags = |env: &BuildEnv| {
            lookup(&policy.build_plan_for("autotools", &PathBuf::from("/src"), env).env, "CFLAGS")
        };
        assert_eq!(cflags(&env).as_deref(), Some("-flto=4"));
        env.serial = true;
        assert_eq!(cflags(&env).as_deref(), Some("-flto=1"));
        env.arch = "aarch64".into();
        assert_eq!(cflags(&env), None);
    }

    #[test]
    fn lto_tier_templates_are_validated() {
        let err = ProbePolicy::parse(
            r#"
schema_version = 1
order = []
[tuning]
jobs = 4
[env.lto.x86_64]
ldflags = ["-flto=$nope"]
"#,
        )
        .err()
        .unwrap();
        assert!(matches!(err, PolicyError::UnknownVar(v) if v == "nope"));
    }

    #[test]
    fn hardening_opt_out_cannot_drop_the_link_contract() {
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["autotools"]
[tuning]
jobs = 4
[env.baseline.x86_64]
cflags = ["-march=x86-64-v2"]
[env.contract.x86_64]
cflags = ["-fcf-protection=full"]
ldflags = ["-Wl,-z,cet-report=error"]
[env.hardening.x86_64]
cflags = ["-D_FORTIFY_SOURCE=3"]
ldflags = ["-Wl,-z,now"]
[probe.autotools]
phases = ["build"]
inject_floor = true
[probe.autotools.build]
command = "make"
args = []
"#,
        )
        .expect("policy parses");
        let flags = |hardening: bool, key: &str| -> String {
            let mut env = base_env();
            env.hardening = hardening;
            policy
                .build_plan_for("autotools", &std::path::PathBuf::from("/src"), &env)
                .env
                .into_iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_default()
        };
        assert_eq!(
            flags(true, "CFLAGS"),
            "-march=x86-64-v2 -fcf-protection=full -D_FORTIFY_SOURCE=3"
        );
        assert_eq!(flags(false, "CFLAGS"), "-march=x86-64-v2 -fcf-protection=full");
        assert_eq!(flags(true, "LDFLAGS"), "-Wl,-z,cet-report=error -Wl,-z,now");
        assert_eq!(flags(false, "LDFLAGS"), "-Wl,-z,cet-report=error");
    }

    #[test]
    fn baseline_ldflags_survive_the_hardening_opt_out() {
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["autotools"]
[tuning]
jobs = 4
[env.baseline.x86_64]
cflags = ["-march=x86-64-v2"]
ldflags = ["-Wl,--hash-style=gnu", "-Wl,-z,pack-relative-relocs"]
[env.hardening.x86_64]
ldflags = ["-Wl,-z,relro"]
[probe.autotools]
phases = ["build"]
inject_floor = true
[probe.autotools.build]
command = "make"
args = []
"#,
        )
        .expect("policy parses");
        let ldflags = |hardening: bool| -> String {
            let mut env = base_env();
            env.hardening = hardening;
            policy
                .build_plan_for("autotools", &std::path::PathBuf::from("/src"), &env)
                .env
                .into_iter()
                .find(|(k, _)| k == "LDFLAGS")
                .map(|(_, v)| v)
                .unwrap_or_default()
        };
        assert_eq!(
            ldflags(true),
            "-Wl,--hash-style=gnu -Wl,-z,pack-relative-relocs -Wl,-z,relro"
        );
        assert_eq!(
            ldflags(false),
            "-Wl,--hash-style=gnu -Wl,-z,pack-relative-relocs"
        );
    }

    // The unset is only worth anything while it is adjacent to the define
    // and nothing re-defines the level after the pair.
    #[test]
    fn fortify_unset_stays_adjacent_and_last() {
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["autotools"]
[tuning]
jobs = 4
[env.hardening.x86_64]
cflags = ["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3", "-fstack-protector-strong"]
[probe.autotools]
phases = ["build"]
inject_floor = true
[probe.autotools.build]
command = "make"
args = []
"#,
        )
        .expect("policy parses");
        let mut env = base_env();
        env.extra_env = vec![("CFLAGS".into(), "-D_FORTIFY_SOURCE=2".into())];
        let cflags = policy
            .build_plan_for("autotools", &std::path::PathBuf::from("/src"), &env)
            .env
            .into_iter()
            .find(|(k, _)| k == "CFLAGS")
            .map(|(_, v)| v)
            .expect("CFLAGS present");
        let u = cflags.find("-U_FORTIFY_SOURCE").expect("unset present");
        let d = cflags
            .find("-D_FORTIFY_SOURCE=3")
            .expect("define present");
        assert_eq!(&cflags[u..d], "-U_FORTIFY_SOURCE ", "{cflags}");
        assert!(
            !cflags[d + "-D_FORTIFY_SOURCE=3".len()..].contains("_FORTIFY_SOURCE"),
            "nothing may touch the level after the pair: {cflags}"
        );
    }

    #[test]
    fn contract_ldflags_reach_an_inject_link_probe() {
        let policy = ProbePolicy::parse(
            r#"
schema_version = 1
order = ["make"]
[tuning]
jobs = 4
[env.contract.x86_64]
ldflags = ["-Wl,-z,cet-report=error"]
[probe.make]
phases = ["build"]
inject_link = true
[probe.make.build]
command = "make"
args = []
"#,
        )
        .expect("policy parses");
        let plan =
            policy.build_plan_for("make", &std::path::PathBuf::from("/src"), &base_env());
        let ldflags = plan
            .env
            .iter()
            .find(|(k, _)| k == "LDFLAGS")
            .map(|(_, v)| v.as_str())
            .unwrap_or_default();
        assert_eq!(ldflags, "-Wl,-z,cet-report=error");
        // inject_link is the ldflags half only: no CFLAGS at all, or a
        // hand-written Makefile's own `CFLAGS ?=` default is replaced.
        assert!(!plan.env.iter().any(|(k, _)| k == "CFLAGS"));
    }

    #[test]
    fn autotools_configure_autoreconfs_when_configure_absent() {
        use crate::probe::BuildEnv;
        use std::path::PathBuf;
        let env = BuildEnv {
            extra_env: vec![],
            env_ops: vec![],
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "x86_64".into(),
            staging: PathBuf::from("/staging"),
            sysroot: None,
            probe_args: vec![],
            libdir: "lib".into(),
            serial: false,
            hardening: true,
            lto: false,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
            rust_declared_deps: std::collections::BTreeMap::new(),
        };
        let plan = ProbePolicy::builtin().build_plan_for("autotools", &PathBuf::from("/src"), &env);
        let script = plan
            .phases
            .iter()
            .find_map(|p| match p {
                Phase::Configure(c) => Some(c.args.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(script[0], "-c");
        let sh = &script[1];
        assert!(sh.contains("autoreconf -fiv"), "missing autoreconf: {sh}");
        // Guarded on configure being absent, scoped to the source tree.
        assert!(sh.contains("test -e '/src'/configure"), "missing guard: {sh}");
        assert!(sh.contains("cd '/src' && autoreconf -fiv"), "wrong cwd: {sh}");
        // autoreconf runs automake in foreign strictness -- snapshots lack
        // the GNU release-tarball files (NEWS/README/...) we never author.
        assert!(
            plan.env
                .iter()
                .any(|(k, v)| k == "AUTOMAKE" && v == "automake --foreign"),
            "missing AUTOMAKE=automake --foreign in {:?}",
            plan.env
        );
    }

    #[test]
    fn user_compiler_flags_are_folded_into_the_composed_values() {
        use crate::probe::BuildEnv;
        use std::path::PathBuf;
        // Recipe-provided CFLAGS/CXXFLAGS/LDFLAGS are pulled out of
        // extra_env and merged into the single composed value for each,
        // never duplicated as a trailing pass-through key.
        let env = BuildEnv {
            extra_env: vec![
                ("CFLAGS".into(), "-DUSER_C".into()),
                ("CXXFLAGS".into(), "-DUSER_CXX".into()),
                ("LDFLAGS".into(), "-Wl,--user".into()),
            ],
            env_ops: vec![],
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "x86_64".into(),
            staging: PathBuf::from("/staging"),
            sysroot: None,
            probe_args: vec![],
            libdir: "lib".into(),
            serial: false,
            hardening: true,
            lto: false,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
            rust_declared_deps: std::collections::BTreeMap::new(),
        };
        let plan = ProbePolicy::builtin().build_plan_for("autotools", &PathBuf::from("/src"), &env);
        let get = |key: &str| {
            plan.env
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
        };
        let cflags = get("CFLAGS");
        assert_eq!(cflags.len(), 1, "exactly one CFLAGS in {:?}", plan.env);
        assert!(cflags[0].contains("-DUSER_C"), "CFLAGS: {}", cflags[0]);
        let cxx = get("CXXFLAGS");
        assert_eq!(cxx.len(), 1, "exactly one CXXFLAGS");
        assert!(cxx[0].contains("-DUSER_CXX"), "CXXFLAGS: {}", cxx[0]);
        let ld = get("LDFLAGS");
        assert_eq!(ld.len(), 1, "exactly one LDFLAGS in {:?}", plan.env);
        // compose_ldflags must emit a real value carrying the user flag.
        assert!(ld[0].contains("-Wl,--user"), "LDFLAGS: {}", ld[0]);
        assert!(!ld[0].is_empty() && ld[0] != "xyzzy");
    }

    fn autotools_cflags(env: &BuildEnv) -> String {
        use std::path::PathBuf;
        ProbePolicy::builtin()
            .build_plan_for("autotools", &PathBuf::from("/src"), env)
            .env
            .into_iter()
            .find(|(k, _)| k == "CFLAGS")
            .map(|(_, v)| v)
            .expect("CFLAGS present")
    }

    fn base_env() -> BuildEnv {
        use std::path::PathBuf;
        BuildEnv {
            extra_env: vec![],
            env_ops: vec![],
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "x86_64".into(),
            staging: PathBuf::from("/staging"),
            sysroot: None,
            probe_args: vec![],
            libdir: "lib".into(),
            serial: false,
            hardening: true,
            lto: false,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
            rust_declared_deps: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn cflags_ops_erase_drops_default_token_and_append_adds() {
        // erase "-g" removes the repro default's debug token; append
        // adds "-gg". The ISA baseline still rides after, untouched.
        let mut env = base_env();
        env.env_ops = vec![(
            "CFLAGS".into(),
            EnvOps {
                erase: Some("-g".into()),
                prepend: None,
                append: Some("-gg".into()),
            },
        )];
        let cflags = autotools_cflags(&env);
        let tokens: Vec<&str> = cflags.split_whitespace().collect();
        assert!(!tokens.contains(&"-g"), "-g not erased: {cflags}");
        assert!(tokens.contains(&"-gg"), "-gg not appended: {cflags}");
        assert!(tokens.contains(&"-O2"), "default -O2 lost: {cflags}");
        assert!(tokens.contains(&"-march=x86-64-v2"), "baseline lost: {cflags}");
        assert!(
            tokens.contains(&"-frandom-seed=demo-1.0"),
            "repro prepend lost: {cflags}"
        );
    }

    #[test]
    fn cflags_ops_cannot_erase_the_floor() {
        // The baseline/hardening floor is appended after ops; an erase
        // targeting a floor token is a no-op (floors are non-negotiable).
        let mut env = base_env();
        env.env_ops = vec![(
            "CFLAGS".into(),
            EnvOps {
                erase: Some("-march=x86-64-v2".into()),
                prepend: None,
                append: None,
            },
        )];
        let cflags = autotools_cflags(&env);
        assert!(
            cflags.split_whitespace().any(|t| t == "-march=x86-64-v2"),
            "floor token must survive erase: {cflags}"
        );
    }

    #[test]
    fn cflags_scalar_replaces_the_default_tail() {
        // Scalar form keeps the historical replace semantics: the repro
        // default tail (-g -O2) is gone, floors still ride after.
        let mut env = base_env();
        env.extra_env = vec![("CFLAGS".into(), "-DUSER".into())];
        let cflags = autotools_cflags(&env);
        let tokens: Vec<&str> = cflags.split_whitespace().collect();
        assert!(tokens.contains(&"-DUSER"));
        assert!(!tokens.contains(&"-O2"), "default tail not replaced: {cflags}");
        assert!(tokens.contains(&"-march=x86-64-v2"), "baseline lost: {cflags}");
    }

    #[test]
    fn non_flag_ops_edit_the_probe_default() {
        // autotools sets AUTOMAKE="automake --foreign"; append edits that
        // inherited value rather than replacing it.
        let mut env = base_env();
        env.env_ops = vec![(
            "AUTOMAKE".into(),
            EnvOps {
                erase: None,
                prepend: None,
                append: Some("--warnings=none".into()),
            },
        )];
        use std::path::PathBuf;
        let plan = ProbePolicy::builtin().build_plan_for("autotools", &PathBuf::from("/src"), &env);
        let automake: Vec<&(String, String)> =
            plan.env.iter().filter(|(k, _)| k == "AUTOMAKE").collect();
        assert_eq!(automake.len(), 1, "exactly one AUTOMAKE: {:?}", plan.env);
        assert_eq!(automake[0].1, "automake --foreign --warnings=none");
    }

    #[test]
    fn apply_ops_erase_is_whole_token_not_substring() {
        let r = apply_ops("-g -g3 -ggdb -O2", &EnvOps {
            erase: Some("-g".into()),
            prepend: None,
            append: None,
        });
        assert_eq!(r, "-g3 -ggdb -O2");
    }

    #[test]
    fn apply_ops_order_is_erase_prepend_append() {
        let r = apply_ops("-a -b", &EnvOps {
            erase: Some("-b".into()),
            prepend: Some("-pre".into()),
            append: Some("-post".into()),
        });
        assert_eq!(r, "-pre -a -post");
    }

    #[test]
    fn apply_ops_erase_multiple_tokens() {
        let r = apply_ops("-a -b -c", &EnvOps {
            erase: Some("-a -c".into()),
            prepend: None,
            append: None,
        });
        assert_eq!(r, "-b");
    }

    #[test]
    fn hardening_floor_is_arch_keyed_and_absent_for_unknown_arch() {
        use crate::probe::BuildEnv;
        use std::path::PathBuf;
        // An arch with no [env.hardening.<arch>] block gets no floor
        // (not x86_64's flags) -- the repro defaults stand alone.
        let env = BuildEnv {
            extra_env: vec![],
            env_ops: vec![],
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "aarch64".into(),
            staging: PathBuf::from("/staging"),
            sysroot: None,
            probe_args: vec![],
            libdir: "lib".into(),
            serial: false,
            hardening: true,
            lto: false,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
            rust_declared_deps: std::collections::BTreeMap::new(),
        };
        let cflags = ProbePolicy::builtin()
            .build_plan_for("autotools", &PathBuf::from("/src"), &env)
            .env
            .into_iter()
            .find(|(k, _)| k == "CFLAGS")
            .unwrap()
            .1;
        assert!(!cflags.contains("-march=x86-64-v2"));
        assert_eq!(cflags, "-fmacro-prefix-map=/src=. -frandom-seed=demo-1.0 -g -O2");
    }

    #[test]
    fn random_seed_follows_name_and_version_not_release() {
        // GCC reads -frandom-seed=0 as unset and seeds LTO section names
        // from /dev/urandom, so the seed must be a real string.
        let seed = |env: &BuildEnv| {
            autotools_cflags(env)
                .split_whitespace()
                .find(|t| t.starts_with("-frandom-seed="))
                .expect("seed present")
                .to_string()
        };
        let a = base_env();
        let mut b = base_env();
        b.pkg_release = "7".into();
        let mut c = base_env();
        c.pkg_version = "1.1".into();
        assert_eq!(seed(&a), "-frandom-seed=demo-1.0");
        assert_eq!(seed(&a), seed(&b));
        assert_eq!(seed(&c), "-frandom-seed=demo-1.1");
    }

    #[test]
    fn jobs_serial_splat_emits_minus_j_one_only_when_serial() {
        let parallel = Ctx {
            vars: BTreeMap::new(),
            jobs: 4,
            serial: false,
            hardening: false,
            lto: false,
            arch: "x86_64".into(),
            probe_args: vec![],
        };
        assert!(expand_arg("$jobs_serial", &parallel).is_empty());
        let serial = Ctx { serial: true, ..parallel };
        assert_eq!(
            expand_arg("$jobs_serial", &serial),
            vec!["-j".to_string(), "1".to_string()]
        );
    }

    #[test]
    fn probe_args_vars_splat_filters_to_assignments() {
        let ctx = Ctx {
            vars: BTreeMap::new(),
            jobs: 4,
            serial: false,
            hardening: false,
            lto: false,
            arch: "x86_64".into(),
            probe_args: vec!["-j4".into(), "all".into(), "PREFIX=/usr".into()],
        };
        assert_eq!(
            expand_arg("$probe_args_vars", &ctx),
            vec!["PREFIX=/usr".to_string()]
        );
        assert_eq!(expand_arg("$probe_args", &ctx), ctx.probe_args);
    }

    #[test]
    fn make_plan_threads_makefile_flag_into_both_phases() {
        use crate::probe::BuildEnv;
        use pkg_build::Phase;
        use std::path::PathBuf;
        let env = BuildEnv {
            extra_env: vec![],
            env_ops: vec![],
            source_date_epoch: 0,
            pkg_name: "demo".into(),
            pkg_version: "1.0".into(),
            pkg_release: "1".into(),
            arch: "x86_64".into(),
            staging: PathBuf::from("/staging"),
            sysroot: None,
            probe_args: vec!["-f".into(), "Makefile.custom".into()],
            libdir: "lib".into(),
            serial: false,
            hardening: true,
            lto: false,
            host_source_tree: None,
            rust_features: Vec::new(),
            rust_no_default_features: false,
            rustc_version: String::new(),
            rust_crate_type: None,
            rust_cdylib: None,
            rust_dep_externs: std::collections::BTreeMap::new(),
            rust_declared_deps: std::collections::BTreeMap::new(),
        };
        let plan = ProbePolicy::builtin().build_plan_for("make", &PathBuf::from("/src"), &env);
        let args_of = |want: &str| -> Vec<String> {
            plan.phases
                .iter()
                .find_map(|ph| match ph {
                    Phase::Build(c) if want == "build" => Some(c.args.clone()),
                    Phase::Install(c) if want == "install" => Some(c.args.clone()),
                    _ => None,
                })
                .unwrap()
        };
        let has_makefile = |args: &[String]| {
            args.windows(2)
                .any(|w| w[0] == "-f" && w[1] == "Makefile.custom")
        };
        assert!(has_makefile(&args_of("build")), "build phase missing -f");
        let install = args_of("install");
        assert!(has_makefile(&install), "install phase missing -f");
        // The install phase carries ONLY the makefile flag from
        // probe_args -- no stray build-phase tokens.
        assert_eq!(&install[0], "-f");
        assert_eq!(&install[1], "Makefile.custom");
        assert!(install.contains(&"install".to_string()));
    }

    #[test]
    fn probe_args_files_splat_keeps_only_makefile_flags() {
        let ctx = Ctx {
            vars: BTreeMap::new(),
            jobs: 4,
            serial: false,
            hardening: false,
            lto: false,
            arch: "x86_64".into(),
            probe_args: vec![
                "-f".into(),
                "Makefile.custom".into(),
                "PREFIX=/usr".into(),
                "all".into(),
                "-j4".into(),
            ],
        };
        assert_eq!(
            expand_arg("$probe_args_files", &ctx),
            vec!["-f".to_string(), "Makefile.custom".to_string()]
        );
    }

    #[test]
    fn probe_args_files_splat_handles_joined_and_eq_forms() {
        let ctx = Ctx {
            vars: BTreeMap::new(),
            jobs: 4,
            serial: false,
            hardening: false,
            lto: false,
            arch: "x86_64".into(),
            probe_args: vec![
                "-fMk".into(),
                "--makefile=Other".into(),
                "--file".into(),
                "Third".into(),
                "DESTDIR=/x".into(),
            ],
        };
        assert_eq!(
            expand_arg("$probe_args_files", &ctx),
            vec![
                "-fMk".to_string(),
                "--makefile=Other".to_string(),
                "--file".to_string(),
                "Third".to_string()
            ]
        );
    }

    #[test]
    fn probe_args_files_splat_empty_when_no_makefile_flag() {
        let ctx = Ctx {
            vars: BTreeMap::new(),
            jobs: 4,
            serial: false,
            hardening: false,
            lto: false,
            arch: "x86_64".into(),
            probe_args: vec!["PREFIX=/usr".into(), "all".into()],
        };
        assert!(expand_arg("$probe_args_files", &ctx).is_empty());
    }

    fn serial_clone(jobs: u32) -> Ctx {
        Ctx {
            vars: BTreeMap::new(),
            jobs,
            serial: true,
            hardening: false,
            lto: false,
            arch: "x86_64".into(),
            probe_args: vec![],
        }
    }

    #[test]
    fn builtin_rustflags_prepend_is_the_build_id_contract() {
        assert_eq!(
            ProbePolicy::builtin().rustflags_prepend(),
            ["-C", "link-arg=-Wl,--build-id=sha1"]
        );
    }
}
