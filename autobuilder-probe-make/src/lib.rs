#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct MakeProbe;

pub fn probe() -> MakeProbe {
    MakeProbe
}

/// A more specific probe owns a tree carrying any of these.
const FOREIGN_MARKERS: &[&str] = &[
    "configure",
    "configure.ac",
    "configure.in",
    "CMakeLists.txt",
    "meson.build",
    "Cargo.toml",
    "go.mod",
];

/// GNU make's lookup order; bare `make` reads only the first that exists.
const MAKEFILE_NAMES: &[&str] = &["GNUmakefile", "makefile", "Makefile"];

/// Deep enough for real fragment layouts, shallow enough to bound the work.
const MAX_INCLUDE_DEPTH: usize = 4;

/// Fail-open: false only when every reachable Makefile was read and none names install.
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
    // An include of /dev/zero or a FIFO would never finish reading.
    if !makefile.is_file() {
        return true;
    }
    let Ok(text) = fs::read_to_string(makefile) else {
        return true;
    };

    let mut includes = Vec::new();
    let mut vars = Vars::default();
    for raw in text.lines() {
        // Tab-indented lines are recipe shell text, not rule grammar.
        if raw.starts_with('\t') {
            continue;
        }
        let line = strip_comment(raw).trim_end();
        if line.trim().is_empty() {
            continue;
        }
        vars.observe(line.trim());
        match classify(line.trim(), &vars) {
            Line::DeclaresInstall | Line::Unresolvable => return true,
            Line::Include(paths) => includes.extend(paths),
            Line::Other => {}
        }
    }

    includes.iter().any(|inc| {
        let path = source_tree.join(inc);
        scan_for_install(source_tree, &path, depth + 1, seen)
    })
}

fn strip_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let hash = (0..bytes.len()).find(|&i| bytes[i] == b'#' && (i == 0 || bytes[i - 1] != b'\\'));
    hash.map_or(raw, |i| &raw[..i])
}

enum Line {
    DeclaresInstall,
    /// Something static analysis cannot settle; callers fail open.
    Unresolvable,
    Include(Vec<String>),
    Other,
}

/// Simple variables of one Makefile, as known at the current line; `None` is a value we cannot settle.
#[derive(Default)]
struct Vars {
    values: BTreeMap<String, Option<String>>,
    cond_depth: usize,
    in_define: bool,
    computed_name_seen: bool,
}

const MAX_EXPANSION_DEPTH: usize = 8;

impl Vars {
    fn observe(&mut self, line: &str) {
        let word = line.split_whitespace().next().unwrap_or("");
        if self.in_define {
            if word == "endef" {
                self.in_define = false;
            }
            return;
        }
        match word {
            "ifdef" | "ifndef" | "ifeq" | "ifneq" => {
                self.cond_depth += 1;
                return;
            }
            "endif" => {
                self.cond_depth = self.cond_depth.saturating_sub(1);
                return;
            }
            "define" => {
                self.in_define = true;
                if let Some(name) = line.split_whitespace().nth(1) {
                    self.poison(name);
                }
                return;
            }
            _ => {}
        }
        let Some((name, op, value)) = parse_assignment(line) else {
            return;
        };
        let words: Vec<&str> = name.split_whitespace().collect();
        let (name, qualified) = match words.as_slice() {
            [n] => (*n, false),
            [q, .., n] if matches!(*q, "export" | "override" | "private" | "unexport") => (*n, true),
            _ => return,
        };
        if name.contains('$') {
            self.computed_name_seen = true;
            return;
        }
        let value = match op {
            _ if qualified || self.cond_depth > 0 || value.ends_with('\\') => None,
            "=" => Some(value.to_string()),
            ":=" | "::=" => Some(self.expand(value, 0)),
            _ => None,
        };
        self.values.insert(name.to_string(), value);
    }

    fn poison(&mut self, name: &str) {
        self.values.insert(name.to_string(), None);
    }

    fn lookup(&self, name: &str) -> Option<&str> {
        if self.computed_name_seen {
            return None;
        }
        self.values.get(name)?.as_deref()
    }

    /// Unresolvable references are left in place, so a `$` in the result means "unknown".
    fn expand(&self, text: &str, depth: usize) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(pos) = rest.find('$') {
            out.push_str(&rest[..pos]);
            let after = &rest[pos..];
            let Some((reference, name)) = variable_reference(after) else {
                out.push('$');
                rest = &after[1..];
                continue;
            };
            match self.lookup(name) {
                Some(value) if depth < MAX_EXPANSION_DEPTH => {
                    out.push_str(&self.expand(value, depth + 1));
                }
                _ => out.push_str(reference),
            }
            rest = &after[reference.len()..];
        }
        out.push_str(rest);
        out
    }
}

/// `$(NAME)` or `${NAME}` with a plain name; functions and substitution refs are not.
fn variable_reference(text: &str) -> Option<(&str, &str)> {
    let close = match text.as_bytes().get(1)? {
        b'(' => ')',
        b'{' => '}',
        _ => return None,
    };
    let end = text.find(close)?;
    let name = &text[2..end];
    let plain = !name.is_empty()
        && !name.contains(|c: char| c.is_whitespace() || "$:,=()%{}".contains(c));
    plain.then(|| (&text[..=end], name))
}

fn parse_assignment(line: &str) -> Option<(&str, &str, &str)> {
    let eq = line.find('=')?;
    let head = &line[..eq];
    let op_start = head
        .trim_end_matches(':')
        .strip_suffix(['+', '?', '!'])
        .map_or_else(|| head.trim_end_matches(':').len(), str::len);
    // A colon before the operator makes this a rule (target-specific variable), not an assignment.
    if line[..op_start].contains(':') {
        return None;
    }
    let name = line[..op_start].trim();
    if name.is_empty() {
        return None;
    }
    Some((name, &line[op_start..=eq], line[eq + 1..].trim()))
}

fn classify(line: &str, vars: &Vars) -> Line {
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
    let targets = vars.expand(targets, 0);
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
    // A phony install with no recipe still resolves; make just does nothing.
    if names.next() == Some(".PHONY") {
        let phony = vars.expand(prereqs.trim_start_matches(':'), 0);
        if phony.split_whitespace().any(|t| t == "install") {
            return Line::DeclaresInstall;
        }
        if phony.contains('$') {
            return Line::Unresolvable;
        }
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
    let word = line.split_whitespace().next()?;
    matches!(word, "include" | "-include" | "sinclude").then(|| line[word.len()..].trim())
}

impl Probe for MakeProbe {
    fn name(&self) -> &str {
        "make"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let Some(makefile) = MAKEFILE_NAMES
            .iter()
            .map(|name| source_tree.join(name))
            .find(|path| path.is_file())
        else {
            return false;
        };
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
