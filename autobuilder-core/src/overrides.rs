use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use autobuilder_classify::{ClassifyOverrides, Pattern, Rule, Target};
use serde::Deserialize;

use crate::error::Error;

/// `overrides.toml` -- per-upstream deltas the autobuilder applies on
/// top of probe defaults.
///
/// Intentionally narrow at MVP: extra deps and conflicts, extra build
/// env, classify rule prepends. Phase overrides (manual command
/// substitutions) will appear when a concrete upstream needs them --
/// they are not in this struct yet by design.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverridesToml {
    pub package: PackageOverrides,
    pub extra_requires: Vec<String>,
    pub extra_conflicts: Vec<String>,
    pub extra_env: Vec<(String, String)>,
    /// Probe-specific extra arguments. Map: probe name -> ordered
    /// list of args appended verbatim to that probe's Configure
    /// phase command. Empty when no `[probe_args]` table is present
    /// in overrides.toml. Probes that don't know about the override
    /// silently ignore the entry; the pipeline does not warn (the
    /// override may legitimately target a probe that simply doesn't
    /// apply to this source tree).
    pub probe_args: BTreeMap<String, Vec<String>>,
    /// Probe names the operator wants the pipeline to skip even when
    /// the probe's `applies()` predicate returns true on this source
    /// tree. Resolves the documented "overlap = error, override
    /// resolves" mechanism: when two probes both claim ownership of
    /// the same staged path, naming the loser here lets the pipeline
    /// proceed with the survivor. Names matching no applying probe
    /// are silently ignored (recipes may legitimately mention probes
    /// that don't apply to this tree).
    pub disabled_probes: BTreeSet<String>,
    pub classify: ClassifyOverrides,
    /// `[build_deps]` table -- urlinux package names the runner
    /// installs in the sandbox rootfs before this recipe's probes
    /// run. Authoritative for build ordering and (via `needed`) for
    /// Requires emission on produced manifests. autobuilder-core
    /// itself does not consume these; `autobuilder-deps` and the
    /// runner do. Parsed here so the schema lives in one place.
    pub build_deps: BuildDepsOverrides,
    /// `[stage]` table -- optional pin into the bootstrap chain.
    /// Stage strings are stored verbatim; semantic decoding is
    /// `autobuilder-deps`' job (it owns the `Stage` enum).
    pub stage: StageOverrides,
    /// `[build]` table -- knobs that gate how probes invoke the
    /// underlying build system.
    pub build: BuildOverrides,
}

/// `[build]` shape. `serial` forces probes to omit `-jN` and run
/// sequentially (default false: probes pick a parallelism
/// appropriate for the recipe's tier -- autotools currently `-j4`).
/// Designer flips it to true on a `FailRepro` verdict and retries;
/// if the retry still fails to reproduce, parallel make wasn't the
/// cause and the failure surfaces for operator review.
///
/// `timeout_secs` raises pkg-build's per-phase wall-clock cap for
/// this recipe. None leaves pkg-build's 2h default in place; Some
/// applies to every phase. Set it when a recipe's build phase
/// legitimately outruns the default -- gcc's full 3-stage bootstrap
/// (which compares stage2 vs stage3 serially) needs hours. Zero is
/// rejected at parse time: a zero cap would SIGKILL the build the
/// instant it starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildOverrides {
    pub serial: bool,
    pub timeout_secs: Option<u64>,
}

/// `[build_deps]` shape. Two lists of urlinux package names: `needed`
/// (install at build time, also surfaces as Requires on the produced
/// manifests) and `host_only` (install at build time but never
/// becomes a Requires -- canonical example is autoreconf-generation
/// tools regenerating configure ahead of the build phase).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildDepsOverrides {
    pub needed: Vec<String>,
    pub host_only: Vec<String>,
}

/// `[stage]` shape. Either bound may be absent; consumers default
/// `min` to the earliest stage and `max` to "native" per
/// docs/design/recipes.md.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StageOverrides {
    pub min: Option<String>,
    pub max: Option<String>,
}

/// Per-upstream package identity. Any field can be left out -- emit
/// time resolves missing values through a fallback chain (probes
/// report version from build metadata first, then URL filename
/// parsing, then tree basename, then this override). When every
/// fallback fails for a given field, emit returns an error.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageOverrides {
    pub name: Option<String>,
    pub version: Option<String>,
    pub release: Option<u32>,
    pub arch: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawOverridesToml {
    #[serde(default)]
    package: RawPackage,
    #[serde(default)]
    deps: RawDeps,
    #[serde(default)]
    env: Vec<RawEnv>,
    #[serde(default)]
    probe_args: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    probes: RawProbes,
    #[serde(default)]
    classify: RawClassify,
    #[serde(default)]
    build_deps: RawBuildDeps,
    #[serde(default)]
    stage: RawStage,
    #[serde(default)]
    build: RawBuild,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    #[serde(default)]
    serial: bool,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawProbes {
    #[serde(default)]
    disabled: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawBuildDeps {
    #[serde(default)]
    needed: Vec<String>,
    #[serde(default)]
    host_only: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawStage {
    #[serde(default)]
    min: Option<String>,
    #[serde(default)]
    max: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawPackage {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    release: Option<u32>,
    #[serde(default)]
    arch: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawDeps {
    #[serde(default)]
    extra_requires: Vec<String>,
    #[serde(default)]
    extra_conflicts: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnv {
    key: String,
    value: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawClassify {
    #[serde(default)]
    prepend: Vec<RawClassifyRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClassifyRule {
    pattern: String,
    target: String,
    #[serde(default)]
    locale: bool,
}

pub fn parse_overrides(path: &Path) -> Result<OverridesToml, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    parse_overrides_str(&text).map_err(|e| attach_path(e, path))
}

fn attach_path(e: Error, path: &Path) -> Error {
    match e {
        Error::Parse { source, .. } => Error::Parse {
            path: path.to_path_buf(),
            source,
        },
        other => other,
    }
}

pub fn parse_overrides_str(text: &str) -> Result<OverridesToml, Error> {
    let raw: RawOverridesToml = toml::from_str(text).map_err(|source| Error::Parse {
        path: PathBuf::from("overrides.toml"),
        source,
    })?;

    let mut seen_env: BTreeSet<String> = BTreeSet::new();
    let mut extra_env = Vec::with_capacity(raw.env.len());
    for e in raw.env {
        if e.key.is_empty() || e.key.contains('=') || e.key.contains('\0') {
            return Err(Error::OverridesEnvKeyInvalid { key: e.key });
        }
        if !seen_env.insert(e.key.clone()) {
            return Err(Error::OverridesEnvDuplicate { key: e.key });
        }
        extra_env.push((e.key, e.value));
    }

    let mut prepend = Vec::with_capacity(raw.classify.prepend.len());
    for r in raw.classify.prepend {
        if r.pattern.is_empty() {
            return Err(Error::OverridesClassifyPatternEmpty);
        }
        if r.target.is_empty() {
            return Err(Error::OverridesClassifyTargetEmpty);
        }
        let target = if r.locale {
            Target::Locale(r.target)
        } else {
            Target::Fixed(r.target)
        };
        prepend.push(Rule {
            pattern: Pattern::compile(&r.pattern),
            target,
        });
    }

    if let Some(name) = raw.package.name.as_deref() {
        if name.is_empty() {
            return Err(Error::OverridesPackageNameEmpty);
        }
    }
    if let Some(version) = raw.package.version.as_deref() {
        if version.is_empty() {
            return Err(Error::OverridesPackageVersionEmpty);
        }
    }
    if let Some(arch) = raw.package.arch.as_deref() {
        if arch.is_empty() {
            return Err(Error::OverridesPackageArchEmpty);
        }
    }

    let mut probe_args: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (probe, args) in raw.probe_args {
        if probe.is_empty() {
            return Err(Error::OverridesProbeArgsProbeEmpty);
        }
        for a in &args {
            if a.is_empty() {
                return Err(Error::OverridesProbeArgsArgEmpty { probe: probe.clone() });
            }
        }
        probe_args.insert(probe, args);
    }

    let mut disabled_probes: BTreeSet<String> = BTreeSet::new();
    for name in raw.probes.disabled {
        if name.is_empty() {
            return Err(Error::OverridesProbesDisabledNameEmpty);
        }
        disabled_probes.insert(name);
    }

    for n in raw.build_deps.needed.iter().chain(raw.build_deps.host_only.iter()) {
        if n.is_empty() {
            return Err(Error::OverridesBuildDepsNameEmpty);
        }
    }

    for which in [&raw.stage.min, &raw.stage.max] {
        if let Some(s) = which.as_deref() {
            if s.is_empty() {
                return Err(Error::OverridesStageValueEmpty);
            }
        }
    }

    if raw.build.timeout_secs == Some(0) {
        return Err(Error::OverridesBuildTimeoutZero);
    }

    Ok(OverridesToml {
        package: PackageOverrides {
            name: raw.package.name,
            version: raw.package.version,
            release: raw.package.release,
            arch: raw.package.arch,
        },
        extra_requires: raw.deps.extra_requires,
        extra_conflicts: raw.deps.extra_conflicts,
        extra_env,
        probe_args,
        disabled_probes,
        classify: ClassifyOverrides { prepend },
        build_deps: BuildDepsOverrides {
            needed: raw.build_deps.needed,
            host_only: raw.build_deps.host_only,
        },
        stage: StageOverrides {
            min: raw.stage.min,
            max: raw.stage.max,
        },
        build: BuildOverrides {
            serial: raw.build.serial,
            timeout_secs: raw.build.timeout_secs,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_overrides_parses() {
        let o = parse_overrides_str("").unwrap();
        assert!(o.extra_requires.is_empty());
        assert!(o.extra_conflicts.is_empty());
        assert!(o.extra_env.is_empty());
        assert!(o.classify.prepend.is_empty());
        assert_eq!(o.package, PackageOverrides::default());
    }

    #[test]
    fn package_section_parses() {
        let text = r#"
[package]
name = "gcc"
version = "13.2.0"
release = 1
arch = "x86_64"
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.package.name.as_deref(), Some("gcc"));
        assert_eq!(o.package.version.as_deref(), Some("13.2.0"));
        assert_eq!(o.package.release, Some(1));
        assert_eq!(o.package.arch.as_deref(), Some("x86_64"));
    }

    #[test]
    fn package_partial_fields_parse() {
        let text = r#"
[package]
name = "foo"
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.package.name.as_deref(), Some("foo"));
        assert_eq!(o.package.version, None);
        assert_eq!(o.package.release, None);
        assert_eq!(o.package.arch, None);
    }

    #[test]
    fn package_empty_name_rejected() {
        let text = r#"
[package]
name = ""
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesPackageNameEmpty)
        ));
    }

    #[test]
    fn package_empty_version_rejected() {
        let text = r#"
[package]
version = ""
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesPackageVersionEmpty)
        ));
    }

    #[test]
    fn package_empty_arch_rejected() {
        let text = r#"
[package]
arch = ""
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesPackageArchEmpty)
        ));
    }

    #[test]
    fn package_unknown_field_rejected() {
        let text = r#"
[package]
mystery = "x"
"#;
        assert!(matches!(parse_overrides_str(text), Err(Error::Parse { .. })));
    }

    #[test]
    fn deps_section_parses() {
        let text = r#"
[deps]
extra_requires = ["libfoo", "libbar"]
extra_conflicts = ["legacy-foo"]
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.extra_requires, vec!["libfoo".to_string(), "libbar".into()]);
        assert_eq!(o.extra_conflicts, vec!["legacy-foo".to_string()]);
    }

    #[test]
    fn env_entries_parse() {
        let text = r#"
[[env]]
key = "CFLAGS"
value = "-O2 -g"

[[env]]
key = "EXTRA"
value = "1"
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.extra_env.len(), 2);
        assert_eq!(o.extra_env[0], ("CFLAGS".into(), "-O2 -g".into()));
    }

    #[test]
    fn env_key_with_equals_rejected() {
        let text = r#"
[[env]]
key = "A=B"
value = "x"
"#;
        match parse_overrides_str(text) {
            Err(Error::OverridesEnvKeyInvalid { key }) => assert_eq!(key, "A=B"),
            other => panic!("expected env key invalid, got {other:?}"),
        }
    }

    #[test]
    fn env_key_empty_rejected() {
        let text = r#"
[[env]]
key = ""
value = "x"
"#;
        match parse_overrides_str(text) {
            Err(Error::OverridesEnvKeyInvalid { key }) => assert!(key.is_empty()),
            other => panic!("expected env key invalid, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_env_key_rejected() {
        let text = r#"
[[env]]
key = "A"
value = "1"

[[env]]
key = "A"
value = "2"
"#;
        match parse_overrides_str(text) {
            Err(Error::OverridesEnvDuplicate { key }) => assert_eq!(key, "A"),
            other => panic!("expected env duplicate, got {other:?}"),
        }
    }

    #[test]
    fn classify_prepend_parses() {
        let text = r#"
[[classify.prepend]]
pattern = "/opt/foo/**"
target = "main"
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.classify.prepend.len(), 1);
        match &o.classify.prepend[0].target {
            Target::Fixed(t) => assert_eq!(t, "main"),
            Target::Locale(_) => panic!("expected fixed target"),
        }
    }

    #[test]
    fn classify_locale_target_parses() {
        let text = r#"
[[classify.prepend]]
pattern = "/usr/share/translations/<L>/**"
target = "lang"
locale = true
"#;
        let o = parse_overrides_str(text).unwrap();
        match &o.classify.prepend[0].target {
            Target::Locale(t) => assert_eq!(t, "lang"),
            Target::Fixed(_) => panic!("expected locale target"),
        }
    }

    #[test]
    fn classify_empty_pattern_rejected() {
        let text = r#"
[[classify.prepend]]
pattern = ""
target = "main"
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesClassifyPatternEmpty)
        ));
    }

    #[test]
    fn classify_empty_target_rejected() {
        let text = r#"
[[classify.prepend]]
pattern = "/x/**"
target = ""
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesClassifyTargetEmpty)
        ));
    }

    #[test]
    fn probe_args_section_parses() {
        let text = r#"
[probe_args]
cmake = ["-DREDIS_STORAGE_BACKEND=OFF", "-DHTTP_STORAGE_BACKEND=OFF"]
autotools = ["--disable-shared"]
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.probe_args.len(), 2);
        assert_eq!(
            o.probe_args.get("cmake").unwrap(),
            &vec![
                "-DREDIS_STORAGE_BACKEND=OFF".to_string(),
                "-DHTTP_STORAGE_BACKEND=OFF".to_string(),
            ]
        );
        assert_eq!(
            o.probe_args.get("autotools").unwrap(),
            &vec!["--disable-shared".to_string()]
        );
    }

    #[test]
    fn probe_args_empty_list_parses() {
        // An explicit empty list is fine -- semantically equivalent
        // to omitting the entry, but tolerate it.
        let text = r#"
[probe_args]
cmake = []
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.probe_args.get("cmake").unwrap(), &Vec::<String>::new());
    }

    #[test]
    fn probe_args_empty_arg_string_rejected() {
        let text = r#"
[probe_args]
cmake = ["-DFOO=1", ""]
"#;
        match parse_overrides_str(text) {
            Err(Error::OverridesProbeArgsArgEmpty { probe }) => {
                assert_eq!(probe, "cmake");
            }
            other => panic!("expected probe args empty-arg rejection, got {other:?}"),
        }
    }

    #[test]
    fn probe_args_missing_section_defaults_empty() {
        let o = parse_overrides_str("").unwrap();
        assert!(o.probe_args.is_empty());
    }

    #[test]
    fn unknown_top_level_key_rejected() {
        let text = r#"
[mystery]
x = 1
"#;
        assert!(matches!(parse_overrides_str(text), Err(Error::Parse { .. })));
    }

    #[test]
    fn build_deps_table_parses() {
        let text = r#"
[build_deps]
needed = ["gcc", "binutils", "make"]
host_only = ["autoconf"]
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.build_deps.needed, vec!["gcc", "binutils", "make"]);
        assert_eq!(o.build_deps.host_only, vec!["autoconf"]);
    }

    #[test]
    fn build_deps_partial_parses() {
        let text = r#"
[build_deps]
needed = ["m4"]
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.build_deps.needed, vec!["m4"]);
        assert!(o.build_deps.host_only.is_empty());
    }

    #[test]
    fn build_deps_missing_defaults_empty() {
        let o = parse_overrides_str("").unwrap();
        assert!(o.build_deps.needed.is_empty());
        assert!(o.build_deps.host_only.is_empty());
    }

    #[test]
    fn build_deps_empty_name_rejected() {
        let text = r#"
[build_deps]
needed = ["gcc", ""]
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesBuildDepsNameEmpty)
        ));
    }

    #[test]
    fn build_deps_empty_host_only_name_rejected() {
        let text = r#"
[build_deps]
host_only = [""]
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesBuildDepsNameEmpty)
        ));
    }

    #[test]
    fn build_deps_unknown_key_rejected() {
        let text = r#"
[build_deps]
optional = ["foo"]
"#;
        assert!(matches!(parse_overrides_str(text), Err(Error::Parse { .. })));
    }

    #[test]
    fn stage_table_parses() {
        let text = r#"
[stage]
min = "stage0"
max = "stage2"
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.stage.min.as_deref(), Some("stage0"));
        assert_eq!(o.stage.max.as_deref(), Some("stage2"));
    }

    #[test]
    fn stage_partial_parses() {
        let text = r#"
[stage]
max = "native"
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.stage.min, None);
        assert_eq!(o.stage.max.as_deref(), Some("native"));
    }

    #[test]
    fn stage_missing_defaults_to_none() {
        let o = parse_overrides_str("").unwrap();
        assert_eq!(o.stage.min, None);
        assert_eq!(o.stage.max, None);
    }

    #[test]
    fn stage_empty_string_rejected() {
        let text = r#"
[stage]
min = ""
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesStageValueEmpty)
        ));
    }

    #[test]
    fn build_section_parses() {
        let text = r#"
[build]
serial = true
timeout_secs = 172800
"#;
        let o = parse_overrides_str(text).unwrap();
        assert!(o.build.serial);
        assert_eq!(o.build.timeout_secs, Some(172800));
    }

    #[test]
    fn build_missing_defaults() {
        let o = parse_overrides_str("").unwrap();
        assert!(!o.build.serial);
        assert_eq!(o.build.timeout_secs, None);
    }

    #[test]
    fn build_timeout_zero_rejected() {
        let text = r#"
[build]
timeout_secs = 0
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesBuildTimeoutZero)
        ));
    }

    #[test]
    fn build_unknown_key_rejected() {
        let text = r#"
[build]
parallelism = 4
"#;
        assert!(matches!(parse_overrides_str(text), Err(Error::Parse { .. })));
    }

    #[test]
    fn probes_disabled_section_parses() {
        let text = r#"
[probes]
disabled = ["autotools", "cmake"]
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.disabled_probes.len(), 2);
        assert!(o.disabled_probes.contains("autotools"));
        assert!(o.disabled_probes.contains("cmake"));
    }

    #[test]
    fn probes_disabled_dedupes() {
        // BTreeSet collapses duplicates; an operator who lists the
        // same probe twice gets it disabled once, not an error.
        let text = r#"
[probes]
disabled = ["meson", "meson"]
"#;
        let o = parse_overrides_str(text).unwrap();
        assert_eq!(o.disabled_probes.len(), 1);
        assert!(o.disabled_probes.contains("meson"));
    }

    #[test]
    fn probes_disabled_empty_name_rejected() {
        let text = r#"
[probes]
disabled = ["meson", ""]
"#;
        assert!(matches!(
            parse_overrides_str(text),
            Err(Error::OverridesProbesDisabledNameEmpty)
        ));
    }

    #[test]
    fn probes_disabled_missing_defaults_empty() {
        let o = parse_overrides_str("").unwrap();
        assert!(o.disabled_probes.is_empty());
    }

    #[test]
    fn probes_unknown_key_rejected() {
        let text = r#"
[probes]
preferred = ["meson"]
"#;
        assert!(matches!(parse_overrides_str(text), Err(Error::Parse { .. })));
    }

    #[test]
    fn stage_unknown_key_rejected() {
        let text = r#"
[stage]
preferred = "stage1"
"#;
        assert!(matches!(parse_overrides_str(text), Err(Error::Parse { .. })));
    }
}
