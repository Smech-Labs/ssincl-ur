#![forbid(unsafe_code)]

//! PEP 517 (modern Python `pyproject.toml`) build-system probe.
//!
//! Detects source trees with a top-level `pyproject.toml`. Builds and
//! installs in a single hermetic `pip install` invocation: no build
//! isolation, no network, no implicit dependency resolution.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct Pep517Probe;

pub fn probe() -> Pep517Probe {
    Pep517Probe
}

impl Probe for Pep517Probe {
    fn name(&self) -> &str {
        "pep517"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("pyproject.toml").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/lib/python*/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let install = Command::new("/usr/bin/pip3")
            .arg("install")
            .arg(".")
            .arg("--prefix=/usr")
            .arg(format!("--root={}", env.staging.display()))
            .arg("--no-deps")
            .arg("--no-build-isolation")
            .arg("--no-index")
            .arg("--no-warn-script-location")
            .arg("--disable-pip-version-check");

        let mut plan_env: Vec<(String, String)> = Vec::new();
        plan_env.push((
            "SOURCE_DATE_EPOCH".to_string(),
            env.source_date_epoch.to_string(),
        ));
        plan_env.push(("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()));
        plan_env.push(("PYTHONHASHSEED".to_string(), "0".to_string()));
        plan_env.push(("PIP_NO_INPUT".to_string(), "1".to_string()));
        for (k, v) in &env.extra_env {
            plan_env.push((k.clone(), v.clone()));
        }

        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Install(install)],
            env: plan_env,
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            bind_mounts: Vec::new(),
        }
    }
}
