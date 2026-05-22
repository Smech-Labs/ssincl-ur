#![forbid(unsafe_code)]

//! Python setuptools (`setup.py`) build-system probe.
//!
//! Detects legacy-style Python projects: a `setup.py` at the root and
//! no `pyproject.toml`. Projects shipping `pyproject.toml` go to the
//! `pep517` probe, which is the modern path.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct SetuptoolsProbe;

pub fn probe() -> SetuptoolsProbe {
    SetuptoolsProbe
}

impl Probe for SetuptoolsProbe {
    fn name(&self) -> &str {
        "setuptools"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let has_setup_py = source_tree.join("setup.py").is_file();
        let has_pyproject = source_tree.join("pyproject.toml").is_file();
        has_setup_py && !has_pyproject
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/lib/python*/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let build = Command::new("/usr/bin/python3")
            .arg("setup.py")
            .arg("build");

        let install = Command::new("/usr/bin/python3")
            .arg("setup.py")
            .arg("install")
            .arg("--prefix=/usr")
            .arg(format!("--root={}", env.staging.display()))
            .arg("--single-version-externally-managed");

        let mut plan_env: Vec<(String, String)> = Vec::new();
        plan_env.push((
            "SOURCE_DATE_EPOCH".to_string(),
            env.source_date_epoch.to_string(),
        ));
        plan_env.push(("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()));
        plan_env.push(("PYTHONHASHSEED".to_string(), "0".to_string()));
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
