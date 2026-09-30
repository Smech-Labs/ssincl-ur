#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::fs;
use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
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

fn applies_app_plugin(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    let apply_false = words.windows(2).any(|w| w == ["apply", "false"]);
    names_app_plugin(line) && !apply_false
}

// Only a `/*` at a token start opens a comment, so globs like '**/*.java' survive.
fn strip_block_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest
        .match_indices("/*")
        .map(|(i, _)| i)
        .find(|&i| i == 0 || rest[..i].ends_with(char::is_whitespace))
    {
        out.push_str(&rest[..i]);
        let body = &rest[i + 2..];
        let end = body.find("*/").map_or(body.len(), |j| j + 2);
        out.extend(body[..end].chars().filter(|&c| c == '\n'));
        rest = &body[end..];
    }
    out.push_str(rest);
    out
}

fn declares_application_plugin(text: &str) -> bool {
    let text = strip_block_comments(text);
    let mut in_plugins_block = false;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or(raw).trim();
        if line.is_empty() {
            continue;
        }
        if in_plugins_block {
            if line.starts_with('}') {
                in_plugins_block = false;
            } else if applies_app_plugin(line) {
                return true;
            }
            continue;
        }
        if line.starts_with("plugins") && line.contains('{') {
            if applies_app_plugin(line) {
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
fn settings_text(source_tree: &Path) -> String {
    let text: String = ["settings.gradle", "settings.gradle.kts"]
        .iter()
        .filter_map(|f| fs::read_to_string(source_tree.join(f)).ok())
        .collect();
    strip_block_comments(&text)
        .lines()
        .map(|l| l.split("//").next().unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n")
}

fn settings_include(settings: &str, name: &str) -> bool {
    ['\'', '"'].iter().any(|q| {
        settings.contains(&format!("{q}{name}{q}")) || settings.contains(&format!("{q}:{name}{q}"))
    })
}

fn subproject_declares_application(source_tree: &Path) -> bool {
    let Ok(entries) = fs::read_dir(source_tree) else {
        return false;
    };
    let settings = settings_text(source_tree);
    entries.flatten().any(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        // buildSrc holds build logic for the build itself; plugins it
        // applies never register tasks in the projects being built.
        if name.starts_with('.') || name == "buildSrc" || name == "gradle" {
            return false;
        }
        e.path().is_dir()
            && settings_include(&settings, &name)
            && build_files_declare_application(&e.path())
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

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("gradle", source_tree, env)
    }
}
