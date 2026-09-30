#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct MakeProbe;

pub fn probe() -> MakeProbe {
    MakeProbe
}

/// Top-level files whose presence means a more specific probe
/// should own this source tree, not the plain-Makefile probe.
const FOREIGN_MARKERS: &[&str] = &[
    "configure",
    "configure.ac",
    "configure.in",
    "CMakeLists.txt",
    "meson.build",
    "Cargo.toml",
    "go.mod",
];

/// How far to follow `include` chains. Deep enough for the fragment
/// layouts real projects use, shallow enough to bound the work.
const MAX_INCLUDE_DEPTH: usize = 4;

/// Whether `make install` has any chance of resolving.
///
/// The install phase is mandatory and fatal, so a Makefile with no
/// `install` rule is a guaranteed failure -- and plenty of hand-written
/// Makefiles genuinely have none. But a Makefile is a program, not a
/// manifest: rules arrive via `include`d fragments, pattern rules and
/// computed target names, so no static check can be exact.
///
/// This is therefore deliberately fail-open. It answers `false` only
/// when every reachable Makefile was read end to end and none of them
/// named `install`. Anything we cannot resolve -- an unreadable file, a
/// variable in an `include` path or in a target name -- answers `true`,
/// so the cost of imprecision is the pre-existing late install failure
/// rather than a working tree we newly refuse to build.
fn has_install_target(source_tree: &Path, makefile: &Path) -> bool {
    let mut seen = BTreeSet::new();
    scan_for_install(source_tree, makefile, 0, &mut seen)
}

fn scan_for_install(
    source_tree: &Path,
    makefile: &Path,
    depth: usize,
    seen: &mut BTreeSet<PathBuf>,
) -> bool {
    // Out of budget is "could not settle it", not "no install rule".
    if depth > MAX_INCLUDE_DEPTH {
        return true;
    }
    if !seen.insert(makefile.to_path_buf()) {
        return false;
    }
    let Ok(text) = fs::read_to_string(makefile) else {
        return true;
    };

    let mut includes = Vec::new();
    for raw in text.lines() {
        // Recipe lines belong to the rule above them, not to the rule
        // grammar; a `install:` inside one is shell text.
        if raw.starts_with('\t') {
            continue;
        }
        let line = raw.split('#').next().unwrap_or(raw).trim_end();
        if line.trim().is_empty() {
            continue;
        }
        match classify(line.trim()) {
            Line::DeclaresInstall => return true,
            Line::Unresolvable => return true,
            Line::Include(paths) => includes.extend(paths),
            Line::Other => {}
        }
    }

    includes.iter().any(|inc| {
        let path = source_tree.join(inc);
        scan_for_install(source_tree, &path, depth + 1, seen)
    })
}

enum Line {
    DeclaresInstall,
    /// Something static analysis cannot settle; callers fail open.
    Unresolvable,
    Include(Vec<String>),
    Other,
}

fn classify(line: &str) -> Line {
    if let Some(rest) = include_body(line) {
        // A computed or globbed include path is not resolvable here.
        if rest.contains('$') || rest.contains('*') || rest.contains('?') {
            return Line::Unresolvable;
        }
        return Line::Include(rest.split_whitespace().map(str::to_string).collect());
    }

    let Some(colon) = line.find(':') else {
        return Line::Other;
    };
    // `X := y` and `X ::= y` are assignments, not rules.
    if line[colon..].trim_start_matches(':').starts_with('=') {
        return Line::Other;
    }
    let (targets, prereqs) = line.split_at(colon);
    if targets.contains('=') {
        return Line::Other;
    }
    if targets.contains('$') {
        return Line::Unresolvable;
    }

    let mut names = targets.split_whitespace();
    if names.clone().any(|t| t == "install") {
        return Line::DeclaresInstall;
    }
    if names.clone().any(|t| t == ".DEFAULT" || pattern_matches_install(t)) {
        return Line::Unresolvable;
    }
    // `.PHONY: install` with no recipe is still a target make can
    // resolve -- it just does nothing -- so it counts.
    if names.next() == Some(".PHONY")
        && prereqs
            .trim_start_matches(':')
            .split_whitespace()
            .any(|t| t == "install")
    {
        return Line::DeclaresInstall;
    }
    Line::Other
}

fn pattern_matches_install(target: &str) -> bool {
    let Some((prefix, suffix)) = target.split_once('%') else {
        return false;
    };
    "install".len() >= prefix.len() + suffix.len()
        && "install".starts_with(prefix)
        && "install".ends_with(suffix)
}

fn include_body(line: &str) -> Option<&str> {
    for kw in ["include ", "-include ", "sinclude "] {
        if let Some(rest) = line.strip_prefix(kw) {
            return Some(rest.trim());
        }
    }
    None
}

impl Probe for MakeProbe {
    fn name(&self) -> &str {
        "make"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let makefile = source_tree.join("Makefile");
        if !makefile.is_file() {
            return false;
        }
        for marker in FOREIGN_MARKERS {
            if source_tree.join(marker).is_file() {
                return false;
            }
        }
        has_install_target(source_tree, &makefile)
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("make", source_tree, env)
    }
}
