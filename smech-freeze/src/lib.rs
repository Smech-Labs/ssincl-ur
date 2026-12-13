#![forbid(unsafe_code)]
//! smech-freeze: pin rolling recipes (a stable snapshot) or thaw them again.
//! See `docs/design/rolling-sources.md`, section 5.

pub mod edit;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;


use autobuilder_core::{RollingSpec, Source, SourceOrigin, parse_recipe_text, resolve_and_fetch};

use edit::Pin;

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub registry: PathBuf,
    /// Recipe directory names to act on; empty means all.
    pub only: Vec<String>,
    pub check: bool,
    pub dry_run: bool,
    pub thaw: bool,
    /// Re-resolve recipes that already have a pin.
    pub refresh: bool,
    pub cache: PathBuf,
    /// Pause before each network resolve (rate limit).
    pub delay: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Frozen { old: String, new: String },
    Thawed,
    /// Already pinned (freeze) or not pinned (thaw): nothing to do.
    Skipped(&'static str),
    /// `--check`: a rolling recipe with no pin.
    Unpinned,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub recipe: String,
    pub outcome: Outcome,
}

/// Every directory under `root` that holds a `recipe.toml`, in name order. Layout-agnostic.
pub fn find_recipes(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if dir.join("recipe.toml").is_file() {
            out.push(dir);
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let hidden = e.file_name().to_string_lossy().starts_with('.');
            if p.is_dir() && !hidden {
                stack.push(p);
            }
        }
    }
    out.sort();
    out
}

fn show(v: &[String]) -> String {
    if v.is_empty() { "-".into() } else { v.join("/") }
}

fn atomic_write(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("toml.freeze-tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

fn process(dir: &Path, o: &Options) -> Outcome {
    let path = dir.join("recipe.toml");
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => return Outcome::Failed(format!("read: {e}")),
    };
    let parsed = match parse_recipe_text(&text, dir) {
        Ok(p) => p,
        Err(e) => return Outcome::Failed(format!("parse: {e}")),
    };
    let rolling: Vec<(&Source, &RollingSpec)> = parsed
        .sources
        .sources
        .iter()
        .filter_map(|s| match &s.origin {
            SourceOrigin::Rolling { spec } => Some((s, spec)),
            _ => None,
        })
        .collect();
    if rolling.is_empty() {
        return Outcome::Skipped("no rolling source");
    }
    let old = rolling.iter().find_map(|(_, sp)| sp.pin.clone()).unwrap_or_default();

    if o.thaw {
        if old.is_empty() {
            return Outcome::Skipped("not pinned");
        }
        return match edit::remove_pins(&text) {
            Ok((new, _)) => finish(&path, dir, &new, o, Outcome::Thawed, false),
            Err(e) => Outcome::Failed(e),
        };
    }
    if o.check {
        return if rolling.iter().any(|(_, sp)| sp.pin.is_none()) { Outcome::Unpinned } else { Outcome::Skipped("pinned") };
    }
    if !o.refresh && rolling.iter().all(|(_, sp)| sp.pin.is_some()) {
        return Outcome::Skipped("already pinned");
    }

    let mut pins = Vec::new();
    let mut version = String::new();
    for (src, spec) in rolling {
        if spec.pin.is_some() && !o.refresh {
            continue;
        }
        if !o.delay.is_zero() {
            std::thread::sleep(o.delay);
        }
        let mut fresh = (*src).clone();
        fresh.origin = SourceOrigin::Rolling { spec: RollingSpec { pin: None, sha256: None, ..spec.clone() } };
        match resolve_and_fetch(&fresh, &o.cache) {
            Ok((pinned, _, caps)) => {
                if version.is_empty() {
                    version = caps.last().cloned().unwrap_or_default();
                }
                pins.push(Pin { source: src.name.clone(), pin: caps, sha256: pinned.sha256 });
            }
            Err(e) => return Outcome::Failed(format!("{}: {e}", src.name)),
        }
    }
    let new_pin = pins.first().map(|p| p.pin.clone()).unwrap_or_default();
    let new_text = match edit::apply_pins(&text, &pins, &version) {
        Ok(t) => t,
        Err(e) => return Outcome::Failed(e),
    };
    finish(&path, dir, &new_text, o, Outcome::Frozen { old: show(&old), new: show(&new_pin) }, true)
}

/// Re-parse the edited text, then write it (unless dry-run). Nothing is written on a parse failure.
fn finish(path: &Path, dir: &Path, new: &str, o: &Options, ok: Outcome, want_pin: bool) -> Outcome {
    match parse_recipe_text(new, dir) {
        Err(e) => return Outcome::Failed(format!("edited recipe does not parse: {e}")),
        Ok(p) => {
            let all_pinned = p.sources.sources.iter().all(|s| match &s.origin {
                SourceOrigin::Rolling { spec } => spec.pin.is_some() == want_pin,
                _ => true,
            });
            if !all_pinned {
                return Outcome::Failed("edited recipe does not have the expected pin state".into());
            }
        }
    }
    if !o.dry_run {
        if let Err(e) = atomic_write(path, new) {
            return Outcome::Failed(format!("write: {e}"));
        }
    }
    ok
}

/// Run over the registry. Rows are in recipe-name order; recipes with nothing to say are included.
pub fn run(o: &Options) -> Vec<Row> {
    let mut rows = Vec::new();
    for dir in find_recipes(&o.registry) {
        let name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if !o.only.is_empty() && !o.only.contains(&name) {
            continue;
        }
        rows.push(Row { recipe: name, outcome: process(&dir, o) });
    }
    rows
}

/// 0 ok, 1 any failure, 2 `--check` found unpinned recipes.
pub fn exit_code(rows: &[Row]) -> u8 {
    if rows.iter().any(|r| matches!(r.outcome, Outcome::Failed(_))) {
        1
    } else if rows.iter().any(|r| r.outcome == Outcome::Unpinned) {
        2
    } else {
        0
    }
}
