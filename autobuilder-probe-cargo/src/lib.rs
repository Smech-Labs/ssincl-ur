#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy, cargo_package_manifest};
use pkg_build::BuildPlan;
use toml::{Table, Value};

#[derive(Debug, Clone, Copy)]
pub struct CargoProbe;

pub fn probe() -> CargoProbe {
    CargoProbe
}

// cargo install stages only bin targets; a lib-only or feature-gated tree stages nothing.
fn produces_binary(source_tree: &Path, manifest: &Table) -> bool {
    let Some(package) = manifest.get("package").and_then(Value::as_table) else {
        return false;
    };
    let enabled = default_features(manifest);
    let explicit: Vec<&Table> = manifest
        .get("bin")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_table).collect())
        .unwrap_or_default();
    if explicit.iter().any(|b| features_satisfied(b, &enabled)) {
        return true;
    }
    if package.get("autobins").and_then(Value::as_bool) == Some(false) {
        return false;
    }
    let claimed = |name: Option<&str>, path: &Path| {
        explicit.iter().any(|b| {
            (name.is_some() && b.get("name").and_then(Value::as_str) == name)
                || b.get("path").and_then(Value::as_str).map(Path::new) == Some(path)
        })
    };
    let main = Path::new("src/main.rs");
    if source_tree.join(main).is_file()
        && !claimed(package.get("name").and_then(Value::as_str), main)
    {
        return true;
    }
    let Ok(entries) = fs::read_dir(source_tree.join("src/bin")) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|e| {
        let file = e.path();
        let rel = Path::new("src/bin").join(e.file_name());
        let (name, rel) = if file.is_file() && file.extension() == Some(OsStr::new("rs")) {
            (file.file_stem().and_then(OsStr::to_str).map(str::to_string), rel)
        } else if file.join("main.rs").is_file() {
            (e.file_name().to_str().map(str::to_string), rel.join("main.rs"))
        } else {
            return false;
        };
        !claimed(name.as_deref(), &rel)
    })
}

fn default_features(manifest: &Table) -> HashSet<String> {
    let features = manifest.get("features").and_then(Value::as_table);
    let mut enabled = HashSet::new();
    let mut queue = vec!["default".to_string()];
    while let Some(f) = queue.pop() {
        if !enabled.insert(f.clone()) {
            continue;
        }
        if let Some((dep, _)) = f.split_once('/').filter(|(d, _)| !d.ends_with('?')) {
            queue.push(dep.to_string());
        }
        let implied = features.and_then(|t| t.get(&f)).and_then(Value::as_array);
        queue.extend(implied.into_iter().flatten().filter_map(Value::as_str).map(str::to_string));
    }
    enabled
}

fn features_satisfied(bin: &Table, enabled: &HashSet<String>) -> bool {
    bin.get("required-features")
        .and_then(Value::as_array)
        .is_none_or(|r| r.iter().all(|f| f.as_str().is_some_and(|f| enabled.contains(f))))
}

impl Probe for CargoProbe {
    fn name(&self) -> &str {
        "cargo"
    }

    // --locked --frozen needs Cargo.lock; lockless trees fall through to rustcrate.
    fn applies(&self, source_tree: &Path) -> bool {
        if !source_tree.join("Cargo.lock").is_file() {
            return false;
        }
        let Ok(text) = fs::read_to_string(source_tree.join("Cargo.toml")) else {
            return false;
        };
        cargo_package_manifest(&text)
            .is_some_and(|manifest| produces_binary(source_tree, &manifest))
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("cargo", source_tree, env)
    }
}
