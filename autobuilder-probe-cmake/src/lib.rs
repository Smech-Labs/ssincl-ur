#![forbid(unsafe_code)]

//! CMake build-system probe.
//!
//! Detects source trees with a top-level `CMakeLists.txt`. Out-of-
//! tree builds in `build/`; install via `cmake --install`.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct CmakeProbe;

pub fn probe() -> CmakeProbe {
    CmakeProbe
}

impl Probe for CmakeProbe {
    fn name(&self) -> &str {
        "cmake"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("CMakeLists.txt").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/**"),
            PathPattern::new("/etc/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let configure = Command::new("/usr/bin/cmake")
            .arg("-S")
            .arg(source_tree.to_string_lossy().to_string())
            .arg("-B")
            .arg(source_tree.join("build").to_string_lossy().to_string())
            .arg("-DCMAKE_BUILD_TYPE=Release")
            .arg("-DCMAKE_INSTALL_PREFIX=/usr")
            .arg("-DCMAKE_INSTALL_SYSCONFDIR=/etc")
            .arg("-DCMAKE_INSTALL_LOCALSTATEDIR=/var")
            .arg(format!("-DCMAKE_INSTALL_LIBDIR={}", env.libdir))
            .args(env.probe_args.iter().cloned());

        // -j4 mirrors autotools' conservative default (parallel enough
        // to cut wall-clock, not so parallel it OOMs on large recipes);
        // the repro-retry-serial mutation rule forces -j1 to defeat
        // parallel-build nondeterminism on a FailRepro verdict.
        let jobs = if env.serial { "1" } else { "4" };
        let build = Command::new("/usr/bin/cmake")
            .arg("--build")
            .arg(source_tree.join("build").to_string_lossy().to_string())
            .arg("-j")
            .arg(jobs);

        let install = Command::new("/usr/bin/cmake")
            .arg("--install")
            .arg(source_tree.join("build").to_string_lossy().to_string());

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
                Phase::Configure(configure),
                Phase::Build(build),
                Phase::Install(install),
            ],
            env: plan_env,
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            work_dir: None,
        }
    }
}
