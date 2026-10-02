#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

// npm installs the yarn-produced node_modules; yarn global install differs between yarn 1 and berry.

use std::fs;
use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct YarnProbe;

// The plan's --frozen-lockfile --production flags are classic-only; berry rejects them.
fn is_berry(source_tree: &Path) -> bool {
    source_tree.join(".yarnrc.yml").exists()
        || source_tree.join(".yarn/releases").is_dir()
        || package_manager_yarn_major(source_tree).is_some_and(|major| major >= 2)
}

fn package_manager_yarn_major(source_tree: &Path) -> Option<u64> {
    let text = fs::read_to_string(source_tree.join("package.json")).ok()?;
    let json: serde_json::Value =
        serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text)).ok()?;
    let version = json.get("packageManager")?.as_str()?.strip_prefix("yarn@")?;
    let end = version.find(|c: char| !c.is_ascii_digit()).unwrap_or(version.len());
    version[..end].parse().ok()
}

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
            && !is_berry(source_tree)
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("yarn", source_tree, env)
    }
}
