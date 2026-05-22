#![forbid(unsafe_code)]

//! Java / Gradle build-system probe.
//!
//! Detects source trees with a top-level `build.gradle`,
//! `build.gradle.kts`, `settings.gradle`, or `settings.gradle.kts`.
//! Build via `gradle assemble`; the install phase invokes
//! `installDist` (provided by the application plugin) -- projects
//! that don't apply that plugin must wire the install via overrides.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct GradleProbe;

pub fn probe() -> GradleProbe {
    GradleProbe
}

const GRADLE_MARKERS: &[&str] = &[
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
];

impl Probe for GradleProbe {
    fn name(&self) -> &str {
        "gradle"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        GRADLE_MARKERS
            .iter()
            .any(|m| source_tree.join(m).is_file())
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/share/java/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let common_args = |c: Command| -> Command {
            c.arg("--offline")
                .arg("--no-daemon")
                .arg("--no-watch-fs")
                .arg("-Dorg.gradle.parallel=false")
        };

        let build = common_args(Command::new("/usr/bin/gradle").arg("assemble"));
        let install = common_args(Command::new("/usr/bin/gradle").arg("installDist"));

        let mut plan_env: Vec<(String, String)> = Vec::new();
        plan_env.push((
            "SOURCE_DATE_EPOCH".to_string(),
            env.source_date_epoch.to_string(),
        ));
        plan_env.push((
            "GRADLE_OPTS".to_string(),
            "-Dorg.gradle.daemon=false -Dorg.gradle.welcome=never".to_string(),
        ));
        for (k, v) in &env.extra_env {
            plan_env.push((k.clone(), v.clone()));
        }

        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Build(build), Phase::Install(install)],
            env: plan_env,
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            bind_mounts: Vec::new(),
        }
    }
}
