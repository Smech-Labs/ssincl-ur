#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::fs;
use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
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

const BUILD_FILES: &[&str] = &["build.gradle", "build.gradle.kts"];

// `installDist` comes from the `application` plugin, or from
// `distribution` which `application` auto-applies. A plain java /
// java-library project has neither, and the build phase will not catch
// it: `assemble` is a lifecycle-base task that succeeds as a no-op on
// any tree with a marker file, so a library sails through the build and
// dies at install with "Task 'installDist' not found". Library-only is
// the majority shape of real Gradle projects, so applies() has to read
// the build script rather than trust the marker. Same reasoning as the
// cargo probe's produces_binary().
const APP_PLUGIN_IDS: &[&str] = &["application", "distribution"];

// A plugin id is a whole token. Keeping '.' and '-' inside the token is
// what stops `com.example.application` and `java-library` from matching.
fn names_app_plugin(line: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.')
        .any(|tok| APP_PLUGIN_IDS.contains(&tok))
}

fn declares_application_plugin(text: &str) -> bool {
    let mut in_plugins_block = false;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or(raw).trim();
        if line.is_empty() {
            continue;
        }
        if in_plugins_block {
            if line.starts_with('}') {
                in_plugins_block = false;
            } else if names_app_plugin(line) {
                return true;
            }
            continue;
        }
        if line.starts_with("plugins") && line.contains('{') {
            if names_app_plugin(line) {
                return true;
            }
            in_plugins_block = !line.contains('}');
            continue;
        }
        // `apply plugin: 'application'`, or an `application { ... }`
        // extension block -- which only parses if the plugin is applied.
        if (line.starts_with("apply") && names_app_plugin(line))
            || (line.starts_with("application") && line.contains('{'))
        {
            return true;
        }
    }
    false
}

fn build_files_declare_application(dir: &Path) -> bool {
    BUILD_FILES.iter().any(|f| {
        fs::read_to_string(dir.join(f)).is_ok_and(|text| declares_application_plugin(&text))
    })
}

// An unqualified `gradle installDist` from the root runs the task in
// every project that has it and only fails when no project does, so a
// multi-project build whose root is a bare aggregator still works.
// Bounded to one level: deeper nesting is rare, and walking an arbitrary
// source tree to answer a detection question is not worth the cost.
fn subproject_declares_application(source_tree: &Path) -> bool {
    let Ok(entries) = fs::read_dir(source_tree) else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        // buildSrc holds build logic for the build itself; plugins it
        // applies never register tasks in the projects being built.
        if name.starts_with('.') || name == "buildSrc" || name == "gradle" {
            return false;
        }
        e.path().is_dir() && build_files_declare_application(&e.path())
    })
}

impl Probe for GradleProbe {
    fn name(&self) -> &str {
        "gradle"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let has_marker = GRADLE_MARKERS
            .iter()
            .any(|m| source_tree.join(m).is_file());
        has_marker
            && (build_files_declare_application(source_tree)
                || subproject_declares_application(source_tree))
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/share/java/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("gradle", source_tree, env)
    }
}
