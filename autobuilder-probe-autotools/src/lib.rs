#![forbid(unsafe_code)]

//! Autotools (autoconf/automake) build-system probe.
//!
//! Detects source trees that build with the classic
//! `./configure && make && make install` sequence. The probe is
//! conservative: it requires a generated `configure` script at the
//! root, or a `configure.ac`/`configure.in` paired with `Makefile.am`
//! (the autoreconf-required shape).
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

/// Stateless autotools probe. Construct via [`probe`].
#[derive(Debug, Default, Clone, Copy)]
pub struct AutotoolsProbe;

/// Probe constructor. Returns a value, not a `Box<dyn Probe>` -- the
/// `dispatcher` boxes it at composition time.
pub fn probe() -> AutotoolsProbe {
    AutotoolsProbe
}

impl Probe for AutotoolsProbe {
    fn name(&self) -> &str {
        "autotools"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        if source_tree.join("configure").is_file() {
            return true;
        }
        let has_autoconf_input =
            source_tree.join("configure.ac").is_file() || source_tree.join("configure.in").is_file();
        let has_automake_input = source_tree.join("Makefile.am").is_file();
        has_autoconf_input && has_automake_input
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/**"),
            PathPattern::new("/etc/**"),
            PathPattern::new("/var/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let configure_cmd = Command::new(source_tree.join("configure"))
            .arg("--prefix=/usr")
            .arg("--sysconfdir=/etc")
            .arg("--localstatedir=/var")
            .arg(format!("--libdir=/usr/{}", env.libdir))
            .arg(format!("--build={}-pc-linux-gnu", env.arch))
            .arg(format!("--host={}-pc-linux-gnu", env.arch))
            .args(env.probe_args.iter().cloned());

        // Parallel by default: `-j4` is conservative enough to
        // not OOM on commodity hardware for the largest stage1
        // recipes (gcc, glibc) while still cutting wall-clock by
        // 5-8x relative to serial. The reproducibility gate
        // catches races; designer's `repro-retry-serial`
        // mutation rule then sets `env.serial = true` and
        // retries. Operators can pin serial up front via
        // `overrides.toml [build] serial = true`.
        let parallel_args: Vec<String> = if env.serial {
            Vec::new()
        } else {
            vec!["-j4".to_string()]
        };
        let make = Command::new("/usr/bin/make").args(parallel_args.iter().cloned());
        let make_install = Command::new("/usr/bin/make")
            .arg(format!("DESTDIR={}", env.staging.display()))
            .args(parallel_args)
            .arg("install");

        let plan_env = compose_repro_env(source_tree, env);

        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![
                Phase::Configure(configure_cmd),
                Phase::Build(make),
                Phase::Install(make_install),
            ],
            env: plan_env,
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            work_dir: None,
        }
    }
}

/// Compose the env vars handed to configure / make.
///
/// Three categories layered in order:
///
///   1. `SOURCE_DATE_EPOCH` -- propagated from the runner so any
///      timestamp embedding (gzip headers, info-page footers, ar
///      archive members) is reproducible.
///
///   2. Reproducibility defaults the probe injects on every build:
///
///        CFLAGS    "-ffile-prefix-map=<src>=. -g -O2"
///        CXXFLAGS  "-ffile-prefix-map=<src>=. -g -O2"
///        LDFLAGS   "-Wl,--build-id=sha1"
///
///      `-ffile-prefix-map` rewrites paths in DWARF debug info,
///      `__FILE__` macro expansions, and assertions to a relative
///      `./` form, so debug-info paths don't bake in the worker's
///      `$STATE/work/<job>/build-N/` directory (which differs
///      between the repro-gate's two runs, then differs between
///      build hosts). `--build-id=sha1` content-hashes the linker
///      build-id note rather than seeding it from `/dev/urandom`,
///      so the note is deterministic and still useful for
///      debuginfod lookup.
///
///      `-g -O2` mirrors autotools' default; emitted only when the
///      user hasn't already set CFLAGS/CXXFLAGS via overrides.
///
///   3. `extra_env` from `overrides.toml` -- user-supplied
///      additions. Composed *with* the probe's defaults rather
///      than replacing them: user CFLAGS get the prefix-map
///      prepended, user LDFLAGS get the build-id flag prepended.
///      A recipe that genuinely wants to opt out of these defaults
///      can override the whole CFLAGS / LDFLAGS string -- a
///      planned future override but not implemented yet (the
///      cleaner shape: a per-recipe boolean in recipe.toml).
fn compose_repro_env(source_tree: &Path, env: &BuildEnv) -> Vec<(String, String)> {
    let prefix_map = format!("-ffile-prefix-map={}=.", source_tree.display());
    let build_id = "-Wl,--build-id=sha1";

    // Split user extra_env into the three flag bags + everything else.
    let mut user_cflags: Option<String> = None;
    let mut user_cxxflags: Option<String> = None;
    let mut user_ldflags: Option<String> = None;
    let mut other_env: Vec<(String, String)> = Vec::new();
    for (k, v) in &env.extra_env {
        match k.as_str() {
            "CFLAGS" => user_cflags = Some(v.clone()),
            "CXXFLAGS" => user_cxxflags = Some(v.clone()),
            "LDFLAGS" => user_ldflags = Some(v.clone()),
            _ => other_env.push((k.clone(), v.clone())),
        }
    }

    // Compose final values. With user override: probe defaults
    // prepended so user flags can shadow them when the option
    // semantically supports later-wins (e.g. `-O0` after `-O2`).
    // Without user override: probe defaults plus the autotools
    // baseline (`-g -O2`) so the build doesn't lose debug + opt
    // by virtue of us setting CFLAGS at all.
    let cflags = match user_cflags {
        Some(uc) => format!("{prefix_map} {uc}"),
        None => format!("{prefix_map} -g -O2"),
    };
    let cxxflags = match user_cxxflags {
        Some(uc) => format!("{prefix_map} {uc}"),
        None => format!("{prefix_map} -g -O2"),
    };
    let ldflags = match user_ldflags {
        Some(ul) => format!("{build_id} {ul}"),
        None => build_id.to_string(),
    };

    let mut out: Vec<(String, String)> = Vec::new();
    out.push((
        "SOURCE_DATE_EPOCH".to_string(),
        env.source_date_epoch.to_string(),
    ));
    out.push(("CFLAGS".to_string(), cflags));
    out.push(("CXXFLAGS".to_string(), cxxflags));
    out.push(("LDFLAGS".to_string(), ldflags));
    out.extend(other_env);
    out
}
