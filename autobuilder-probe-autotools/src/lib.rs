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
/// `pr-autobuilder-runner` boxes it at composition time.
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
            .arg("--libdir=/usr/lib")
            .arg(format!("--build={}-pc-linux-gnu", env.arch))
            .arg(format!("--host={}-pc-linux-gnu", env.arch))
            .args(env.probe_args.iter().cloned());

        let make = Command::new("/usr/bin/make");
        let make_install = Command::new("/usr/bin/make").arg("install");

        let mut plan_env: Vec<(String, String)> = Vec::new();
        plan_env.push((
            "SOURCE_DATE_EPOCH".to_string(),
            env.source_date_epoch.to_string(),
        ));
        for (k, v) in &env.extra_env {
            plan_env.push((k.clone(), v.clone()));
        }

        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![
                Phase::Configure(configure_cmd),
                Phase::Build(make),
                Phase::Install(make_install),
            ],
            env: plan_env,
            net: NetMode::None,
        }
    }
}
