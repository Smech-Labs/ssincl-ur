//! Pipeline-facing view of a recipe's "overrides" surface.
//!
//! The unified `recipe.toml` parser ([`crate::recipe`]) parses every
//! table in the file at once. `OverridesToml` is the slice of that
//! parse the build pipeline (`pipeline.rs`, `probe.rs`,
//! `classify_outputs`, ...) cares about: extra runtime deps, env
//! overrides, classify rules, probe args, disabled probes, build
//! knobs, plus the `[build_deps]` / `[stage]` blocks that
//! `autobuilder-deps` consumes.
//!
//! The shape mirrors the previous `overrides.toml`-derived struct so
//! existing pipeline call-sites keep compiling -- the parser
//! changed, the consumer shape didn't.

use std::collections::{BTreeMap, BTreeSet};

use autobuilder_classify::ClassifyOverrides;

use crate::recipe::{EnvOps, EnvValue, Permission, RecipeToml, RustCrateType};

/// `[build]` shape. `serial` forces probes to omit `-jN` and run
/// sequentially. `timeout_secs` raises pkg-build's per-phase
/// wall-clock cap (None leaves the 2h default in place).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOverrides {
    pub serial: bool,
    pub timeout_secs: Option<u64>,
    /// Apply the hardening + ISA floor (default true); recipe opt-out
    /// via `[build] hardening = false`.
    pub hardening: bool,
    /// `[build] makefile` -- drive the make probe with `make -f <name>`
    /// for both phases, and force the make probe to apply even when a
    /// more specific build-system marker is present.
    pub makefile: Option<String>,
    /// `[build] subdir` -- build a subdirectory of the unpacked source (a
    /// workspace-member crate) rather than its root. `None` builds the root.
    pub subdir: Option<String>,
    /// `[build] seccomp` -- per-recipe override of the seccomp deny action.
    /// `None` defers to the dispatch.toml fleet default. See
    /// `pkg_build::SeccompDenyAction`.
    pub seccomp: Option<pkg_build::SeccompDenyAction>,
    /// `[build] post_install` -- shell snippets appended as extra install
    /// phases after the winning probe. Each runs `sh -c <snippet>` at the
    /// source root with `DESTDIR` set. Empty for most recipes.
    pub post_install: Vec<String>,
}

impl Default for BuildOverrides {
    fn default() -> Self {
        Self {
            serial: false,
            timeout_secs: None,
            hardening: true,
            makefile: None,
            subdir: None,
            seccomp: None,
            post_install: Vec::new(),
        }
    }
}

/// `[check]` shape -- per-package control of the post-gate test suite.
/// See docs/design/package-testing.md.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOverrides {
    pub enabled: bool,
    pub required: bool,
    /// Override the probe's default check command (program + args). When
    /// `command` is `None`, the probe default runs.
    pub command: Option<String>,
    pub args: Vec<String>,
    /// Working directory for an override `command`. `None` inherits the
    /// probe's check cwd (typically `$build_dir`). Ignored without
    /// `command`.
    pub cwd: Option<String>,
    /// Force-pick the test runner instead of auto-detecting it from the
    /// built tree. `None` auto-detects.
    pub runner: Option<String>,
}

impl Default for CheckOverrides {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            command: None,
            args: Vec::new(),
            cwd: None,
            runner: None,
        }
    }
}

/// `[build_deps]` shape -- Ur Project package names installed in the
/// sandbox rootfs before this recipe's probes run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildDepsOverrides {
    pub needed: Vec<String>,
    pub host_only: Vec<String>,
}

/// `[stage]` shape. Either bound may be absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StageOverrides {
    pub min: Option<String>,
    pub max: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverridesToml {
    pub extra_requires: Vec<String>,
    pub extra_conflicts: Vec<String>,
    /// Per-subpackage runtime requires, keyed by subpackage name. A
    /// bare token targets a sibling subpackage of this recipe
    /// (version-pinned); a token with a `/` is a literal external
    /// package capability. Applied on top of `extra_requires`.
    pub subpackage_requires: BTreeMap<String, Vec<String>>,
    /// Ordered (key, value) pairs derived from scalar `[env]` entries
    /// (the `KEY = "value"` replace form). Order is the BTreeMap
    /// iteration order (alphabetical by key) so probes receive a
    /// deterministic env layering.
    pub extra_env: Vec<(String, String)>,
    /// Ordered (key, ops) pairs derived from ops-table `[env]` entries
    /// (the `KEY = { erase/prepend/append }` form). Resolved against the
    /// inherited value in `probe_policy::compose_env`. Alphabetical by
    /// key, same as `extra_env`.
    pub env_ops: Vec<(String, EnvOps)>,
    pub probe_args: BTreeMap<String, Vec<String>>,
    pub disabled_probes: BTreeSet<String>,
    /// `[probes].preferred` -- force this probe to win best-probe-wins.
    pub preferred_probe: Option<String>,
    /// `[probes].allow_multiple` -- run every applying probe instead of
    /// selecting one, and check their owned-file sets do not overlap.
    pub allow_multiple_probes: bool,
    /// `[rust].crate_type` -- the lib/bin routing signal. `Lib` marks the
    /// rustlib-only sibling recipe of a lib+bin crate; the selector keeps
    /// the bin-building cargo probe off it (the binary is a separate
    /// `<name>/bin` recipe).
    pub rust_crate_type: Option<RustCrateType>,
    pub classify: ClassifyOverrides,
    pub build_deps: BuildDepsOverrides,
    pub stage: StageOverrides,
    pub build: BuildOverrides,
    pub check: CheckOverrides,
    /// `[package].exclude` -- glob list of staged paths to prune from
    /// the package before classify/emit.
    pub exclude: Vec<String>,
    /// `[[permissions]]` -- explicit staged-file mode overrides applied
    /// at emit (the setuid/setgid `%attr` analogue).
    pub permissions: Vec<Permission>,
}

impl OverridesToml {
    pub fn from_recipe(recipe: &RecipeToml) -> Self {
        let mut extra_env: Vec<(String, String)> = Vec::new();
        let mut env_ops: Vec<(String, EnvOps)> = Vec::new();
        for (k, v) in &recipe.env {
            match v {
                EnvValue::Set(s) => extra_env.push((k.clone(), s.clone())),
                EnvValue::Ops(o) => env_ops.push((k.clone(), o.clone())),
            }
        }
        OverridesToml {
            extra_requires: recipe.deps.extra_requires.clone(),
            extra_conflicts: recipe.deps.extra_conflicts.clone(),
            subpackage_requires: recipe.deps.subpackage_requires.clone(),
            extra_env,
            env_ops,
            probe_args: recipe.probe_args.clone(),
            disabled_probes: recipe.probes.disabled.clone(),
            preferred_probe: recipe.probes.preferred.clone(),
            allow_multiple_probes: recipe.probes.allow_multiple,
            rust_crate_type: recipe.rust.crate_type,
            classify: recipe.classify.clone(),
            build_deps: BuildDepsOverrides {
                needed: recipe.build_deps.needed.clone(),
                host_only: recipe.build_deps.host_only.clone(),
            },
            stage: StageOverrides {
                min: recipe.stage.min.clone(),
                max: recipe.stage.max.clone(),
            },
            build: BuildOverrides {
                serial: recipe.build.serial,
                timeout_secs: recipe.build.timeout_secs,
                hardening: recipe.build.hardening,
                makefile: recipe.build.makefile.clone(),
                subdir: recipe.build.subdir.clone(),
                seccomp: recipe.build.seccomp,
                post_install: recipe.build.post_install.clone(),
            },
            check: CheckOverrides {
                enabled: recipe.check.enabled,
                required: recipe.check.required,
                command: recipe.check.command.clone(),
                args: recipe.check.args.clone(),
                cwd: recipe.check.cwd.clone(),
                runner: recipe.check.runner.clone(),
            },
            exclude: recipe.exclude.clone(),
            permissions: recipe.permissions.clone(),
        }
    }
}
