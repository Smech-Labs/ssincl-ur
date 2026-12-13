#![forbid(unsafe_code)]
//! smech-freeze: pin rolling recipes (a stable snapshot) or thaw them again.
//! See `docs/design/rolling-sources.md`, section 5.
//!
//! Two layouts are handled: `recipe.toml` (edited with `toml_edit`) and the Debian-shaped `spk/`
//! directory (`spk/sources` gets `Pin:` and `Sha256:`, and `spk/changelog` gets an entry, because the
//! version of an `spk/` package lives in its changelog).

pub mod edit;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use autobuilder_core::{RecipeToml, RollingSpec, Source, SourceOrigin, parse_recipe, resolve_and_fetch};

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
    /// `Name <email>` for the changelog entry of an `spk/` package. Required to freeze or thaw one.
    pub maintainer: Option<String>,
    /// UNIX time for that entry; now when `None`.
    pub timestamp: Option<i64>,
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

fn is_spk_dir(d: &Path) -> bool {
    ["control", "changelog", "sources"].iter().any(|f| d.join(f).is_file())
}

fn is_package(d: &Path) -> bool {
    d.join("recipe.toml").is_file() || is_spk_dir(&d.join("spk"))
}

/// Every package directory under `root` (holding `recipe.toml` or `spk/`), in name order.
/// Layout-agnostic.
pub fn find_recipes(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if is_package(&dir) {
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
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.freeze-tmp"));
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn rolling_of(parsed: &RecipeToml) -> Vec<(&Source, &RollingSpec)> {
    parsed
        .sources
        .sources
        .iter()
        .filter_map(|s| match &s.origin {
            SourceOrigin::Rolling { spec } => Some((s, spec)),
            _ => None,
        })
        .collect()
}

/// What to do to one package, decided before any layout-specific editing.
enum Plan {
    Done(Outcome),
    Thaw,
    Freeze { pins: Vec<Pin>, version: String, old: String },
}

fn plan(parsed: &RecipeToml, o: &Options) -> Plan {
    let rolling = rolling_of(parsed);
    if rolling.is_empty() {
        return Plan::Done(Outcome::Skipped("no rolling source"));
    }
    let old = rolling.iter().find_map(|(_, sp)| sp.pin.clone()).unwrap_or_default();
    if o.thaw {
        return if old.is_empty() { Plan::Done(Outcome::Skipped("not pinned")) } else { Plan::Thaw };
    }
    if o.check {
        let unpinned = rolling.iter().any(|(_, sp)| sp.pin.is_none());
        return Plan::Done(if unpinned { Outcome::Unpinned } else { Outcome::Skipped("pinned") });
    }
    if !o.refresh && rolling.iter().all(|(_, sp)| sp.pin.is_some()) {
        return Plan::Done(Outcome::Skipped("already pinned"));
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
            Err(e) => return Plan::Done(Outcome::Failed(format!("{}: {e}", src.name))),
        }
    }
    Plan::Freeze { pins, version, old: show(&old) }
}

fn process(dir: &Path, o: &Options) -> Outcome {
    let parsed = match parse_recipe(dir) {
        Ok(p) => p,
        Err(e) => return Outcome::Failed(format!("parse: {e}")),
    };
    let toml_layout = dir.join("recipe.toml").is_file();
    match plan(&parsed, o) {
        Plan::Done(out) => out,
        Plan::Thaw if toml_layout => thaw_toml(dir, o),
        Plan::Thaw => thaw_spk(dir, o),
        Plan::Freeze { pins, version, old } => {
            let new = show(&pins.first().map(|p| p.pin.clone()).unwrap_or_default());
            let out = Outcome::Frozen { old, new };
            if toml_layout { freeze_toml(dir, o, &pins, &version, out) } else { freeze_spk(dir, o, &pins, &version, out) }
        }
    }
}

// ---------------------------------------------------------------- recipe.toml

/// Re-parse the edited text, then write it (unless dry-run). Nothing is written on a parse failure.
fn finish_toml(dir: &Path, new: &str, o: &Options, ok: Outcome, want_pin: bool) -> Outcome {
    match autobuilder_core::parse_recipe_text(new, dir) {
        Err(e) => return Outcome::Failed(format!("edited recipe does not parse: {e}")),
        Ok(p) => {
            let all = p.sources.sources.iter().all(|s| match &s.origin {
                SourceOrigin::Rolling { spec } => spec.pin.is_some() == want_pin,
                _ => true,
            });
            if !all {
                return Outcome::Failed("edited recipe does not have the expected pin state".into());
            }
        }
    }
    if !o.dry_run {
        if let Err(e) = atomic_write(&dir.join("recipe.toml"), new) {
            return Outcome::Failed(format!("write: {e}"));
        }
    }
    ok
}

fn thaw_toml(dir: &Path, o: &Options) -> Outcome {
    let text = match fs::read_to_string(dir.join("recipe.toml")) {
        Ok(t) => t,
        Err(e) => return Outcome::Failed(format!("read: {e}")),
    };
    match edit::remove_pins(&text) {
        Ok((new, _)) => finish_toml(dir, &new, o, Outcome::Thawed, false),
        Err(e) => Outcome::Failed(e),
    }
}

fn freeze_toml(dir: &Path, o: &Options, pins: &[Pin], version: &str, ok: Outcome) -> Outcome {
    let text = match fs::read_to_string(dir.join("recipe.toml")) {
        Ok(t) => t,
        Err(e) => return Outcome::Failed(format!("read: {e}")),
    };
    match edit::apply_pins(&text, pins, version) {
        Ok(new) => finish_toml(dir, &new, o, ok, true),
        Err(e) => Outcome::Failed(e),
    }
}

// ---------------------------------------------------------------- spk/

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let dst = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_tree(&e.path(), &dst)?;
        } else {
            fs::copy(e.path(), dst)?;
        }
    }
    Ok(())
}

/// The new `spk/changelog` text, after checking that the edited `spk/` reads back from a scratch copy
/// with the expected pin state.
fn spk_edit(dir: &Path, o: &Options, sources: &str, version: &str, release: Option<u32>, message: &str, want_pin: bool) -> Result<String, String> {
    let spk = dir.join("spk");
    let old_cl = fs::read_to_string(spk.join("changelog")).map_err(|e| format!("read spk/changelog: {e}"))?;
    let (_, _, top_release, dist) = spk_dir::top_of(&old_cl).map_err(|e| e.to_string())?;
    let who = o.maintainer.clone().ok_or("no maintainer for the changelog entry: pass --maintainer or set SPK_MAINTAINER")?;
    let release = release.unwrap_or(top_release + 1);
    let msgs = [message.to_string()];
    let entry = spk_dir::NewEntry { version, release, distribution: &dist, urgency: "medium", messages: &msgs, maintainer: &who, timestamp: o.timestamp.unwrap_or_else(now) };
    let new_cl = spk_dir::add_entry(&old_cl, &entry).map_err(|e| e.to_string())?;

    let scratch = o.cache.join(format!(".freeze-check-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    let check = (|| -> Result<(), String> {
        copy_tree(&spk, &scratch).map_err(|e| format!("scratch copy: {e}"))?;
        fs::write(scratch.join("sources"), sources).map_err(|e| e.to_string())?;
        fs::write(scratch.join("changelog"), &new_cl).map_err(|e| e.to_string())?;
        let doc = spk_dir::read(&scratch).map_err(|e| format!("edited spk/ does not read back: {e}"))?;
        let ok = doc.get("source").and_then(|s| s.as_array()).is_some_and(|a| {
            a.iter().filter_map(|s| s.get("rolling")).all(|r| r.get("pin").is_some() == want_pin)
        });
        if ok { Ok(()) } else { Err("edited spk/ does not have the expected pin state".into()) }
    })();
    let _ = fs::remove_dir_all(&scratch);
    check?;
    Ok(new_cl)
}

fn write_spk(dir: &Path, sources: &str, changelog: &str) -> Result<(), String> {
    let spk = dir.join("spk");
    let old_sources = fs::read_to_string(spk.join("sources")).map_err(|e| format!("read: {e}"))?;
    atomic_write(&spk.join("sources"), sources).map_err(|e| format!("write spk/sources: {e}"))?;
    if let Err(e) = atomic_write(&spk.join("changelog"), changelog) {
        let _ = atomic_write(&spk.join("sources"), &old_sources);
        return Err(format!("write spk/changelog: {e} (spk/sources restored)"));
    }
    Ok(())
}

fn freeze_spk(dir: &Path, o: &Options, pins: &[Pin], version: &str, ok: Outcome) -> Outcome {
    let text = match fs::read_to_string(dir.join("spk/sources")) {
        Ok(t) => t,
        Err(e) => return Outcome::Failed(format!("read spk/sources: {e}")),
    };
    let new_sources = match edit::apply_pins_spk(&text, pins) {
        Ok(t) => t,
        Err(e) => return Outcome::Failed(e),
    };
    let msg = format!("Freeze at {version}: pin the rolling sources.");
    match spk_edit(dir, o, &new_sources, version, Some(1), &msg, true) {
        Err(e) => Outcome::Failed(e),
        Ok(_) if o.dry_run => ok,
        Ok(cl) => match write_spk(dir, &new_sources, &cl) {
            Ok(()) => ok,
            Err(e) => Outcome::Failed(e),
        },
    }
}

fn thaw_spk(dir: &Path, o: &Options) -> Outcome {
    let text = match fs::read_to_string(dir.join("spk/sources")) {
        Ok(t) => t,
        Err(e) => return Outcome::Failed(format!("read spk/sources: {e}")),
    };
    let (new_sources, changed) = edit::remove_pins_spk(&text);
    if !changed {
        return Outcome::Skipped("not pinned");
    }
    match spk_edit(dir, o, &new_sources, "rolling", None, "Thaw: follow upstream again.", false) {
        Err(e) => Outcome::Failed(e),
        Ok(_) if o.dry_run => Outcome::Thawed,
        Ok(cl) => match write_spk(dir, &new_sources, &cl) {
            Ok(()) => Outcome::Thawed,
            Err(e) => Outcome::Failed(e),
        },
    }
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
