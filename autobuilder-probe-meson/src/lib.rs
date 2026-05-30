#![forbid(unsafe_code)]

//! Meson + Ninja build-system probe.
//!
//! Detects source trees with a top-level `meson.build`. Standard
//! flow: `meson setup` -> `meson compile` -> `meson install`.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct MesonProbe;

pub fn probe() -> MesonProbe {
    MesonProbe
}

impl Probe for MesonProbe {
    fn name(&self) -> &str {
        "meson"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("meson.build").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/**"),
            PathPattern::new("/etc/**"),
            PathPattern::new("/var/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let build_dir = source_tree.join("build").to_string_lossy().to_string();

        let setup = Command::new("/usr/bin/meson")
            .arg("setup")
            .arg(&build_dir)
            .arg(source_tree.to_string_lossy().to_string())
            .arg("--prefix=/usr")
            .arg("--sysconfdir=/etc")
            .arg("--localstatedir=/var")
            .arg(format!("--libdir={}", env.libdir))
            .arg("--buildtype=release")
            .arg("--wrap-mode=nodownload")
            .args(env.probe_args.iter().cloned());

        // `meson compile` drives ninja, which is parallel by default.
        // The repro-retry-serial mutation rule forces single-job to
        // defeat parallel-build nondeterminism on a FailRepro verdict.
        let compile = {
            let c = Command::new("/usr/bin/meson")
                .arg("compile")
                .arg("-C")
                .arg(&build_dir);
            if env.serial {
                c.arg("-j").arg("1")
            } else {
                c
            }
        };

        let install = Command::new("/usr/bin/meson")
            .arg("install")
            .arg("-C")
            .arg(&build_dir)
            .arg("--no-rebuild");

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
                Phase::Configure(setup),
                Phase::Build(compile),
                Phase::Install(install),
            ],
            env: plan_env,
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            work_dir: None,
        }
    }
}
