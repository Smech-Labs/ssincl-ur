#![forbid(unsafe_code)]

//! Cargo (Rust) build-system probe.
//!
//! Detects source trees built with cargo: a top-level `Cargo.toml`
//! containing a `[package]` block. Workspace-only `Cargo.toml`
//! (no `[package]`) is rejected -- workspace roots are typically not
//! shipped as upstream tarballs; the publishable crates inside are.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::fs;
use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

#[derive(Debug, Default, Clone, Copy)]
pub struct CargoProbe;

pub fn probe() -> CargoProbe {
    CargoProbe
}

fn has_package_block(manifest: &Path) -> bool {
    let Ok(text) = fs::read_to_string(manifest) else {
        return false;
    };
    text.lines().any(|l| {
        let l = l.trim_start();
        l == "[package]" || l.starts_with("[package]")
    })
}

impl Probe for CargoProbe {
    fn name(&self) -> &str {
        "cargo"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let manifest = source_tree.join("Cargo.toml");
        manifest.is_file() && has_package_block(&manifest)
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![PathPattern::new("/usr/bin/**")]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let build = Command::new("/usr/bin/cargo")
            .arg("build")
            .arg("--release")
            .arg("--locked")
            .arg("--frozen");

        let install = Command::new("/usr/bin/cargo")
            .arg("install")
            .arg("--path")
            .arg(".")
            .arg(format!("--root={}/usr", env.staging.display()))
            .arg("--locked")
            .arg("--frozen")
            .arg("--no-track");

        let mut plan_env: Vec<(String, String)> = Vec::new();
        plan_env.push((
            "SOURCE_DATE_EPOCH".to_string(),
            env.source_date_epoch.to_string(),
        ));
        plan_env.push(("CARGO_TERM_COLOR".to_string(), "never".to_string()));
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
