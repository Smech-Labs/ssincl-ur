#![forbid(unsafe_code)]

//! Java / Maven build-system probe.
//!
//! Detects source trees with a top-level `pom.xml`. Build via
//! `mvn package`; install via `mvn install` (writes to the
//! sandbox-local m2 cache). The FHS handoff (target/*.jar ->
//! /usr/share/java) is overrides territory, same caveat as gradle.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct MavenProbe;

pub fn probe() -> MavenProbe {
    MavenProbe
}

impl Probe for MavenProbe {
    fn name(&self) -> &str {
        "maven"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("pom.xml").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/share/java/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let common = |c: Command| -> Command {
            c.arg("--offline")
                .arg("--batch-mode")
                .arg("--no-transfer-progress")
                .arg("-DskipTests")
        };

        let build = common(Command::new("/usr/bin/mvn").arg("package"));
        let install = common(Command::new("/usr/bin/mvn").arg("install"));

        let mut plan_env: Vec<(String, String)> = Vec::new();
        plan_env.push((
            "SOURCE_DATE_EPOCH".to_string(),
            env.source_date_epoch.to_string(),
        ));
        plan_env.push((
            "MAVEN_OPTS".to_string(),
            "-Dmaven.repo.local=./.m2 -Dorg.slf4j.simpleLogger.showDateTime=false".to_string(),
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
