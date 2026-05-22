#![forbid(unsafe_code)]

//! Node.js / yarn build-system probe.
//!
//! Detects source trees with a top-level `package.json` and a
//! `yarn.lock`. Build via `yarn install --frozen-lockfile`; install
//! globally via npm (yarn's global-install story is unstable across
//! yarn 1 / berry; npm understands yarn-installed `node_modules`).
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct YarnProbe;

pub fn probe() -> YarnProbe {
    YarnProbe
}

impl Probe for YarnProbe {
    fn name(&self) -> &str {
        "yarn"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("package.json").is_file()
            && source_tree.join("yarn.lock").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/lib/node_modules/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let build = Command::new("/usr/bin/yarn")
            .arg("install")
            .arg("--frozen-lockfile")
            .arg("--offline")
            .arg("--non-interactive")
            .arg("--ignore-scripts")
            .arg("--production");

        let install = Command::new("/usr/bin/npm")
            .arg("install")
            .arg("-g")
            .arg(format!("--prefix={}/usr", env.staging.display()))
            .arg("--offline")
            .arg("--no-audit")
            .arg("--no-fund")
            .arg("--ignore-scripts")
            .arg(".");

        let mut plan_env: Vec<(String, String)> = Vec::new();
        plan_env.push((
            "SOURCE_DATE_EPOCH".to_string(),
            env.source_date_epoch.to_string(),
        ));
        plan_env.push(("YARN_ENABLE_TELEMETRY".to_string(), "0".to_string()));
        plan_env.push(("npm_config_audit".to_string(), "false".to_string()));
        plan_env.push(("npm_config_fund".to_string(), "false".to_string()));
        plan_env.push(("npm_config_update_notifier".to_string(), "false".to_string()));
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
