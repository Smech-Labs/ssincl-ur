//! `live-install` -- the probe, the profile index, and (with `--features
//! gui`) the window.
//!
//! The two privileged operations are subcommands rather than work the GUI
//! does itself, so that each is one `pkexec` call and both are runnable, and
//! testable, from a terminal with no display.

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
usage:
  live-install probe [--json] [--floor BYTES]
  live-install profiles [--json] [--dir DIR]
  live-install gui
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("live-install: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(argv: &[&str]) -> Result<(), String> {
    let json = argv.contains(&"--json");
    match argv.first().copied() {
        Some("probe") => probe(json, flag_u64(argv, "--floor")?.unwrap_or(0)),
        Some("profiles") => profiles(json, flag_path(argv, "--dir")),
        Some("gui") | None => gui(),
        Some("-h") | Some("--help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(format!("unknown command {other:?}\n{USAGE}")),
    }
}

fn probe(json: bool, floor: u64) -> Result<(), String> {
    let disks = live_install::probe::probe(floor).map_err(|e| e.to_string())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&disks).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if disks.is_empty() {
        println!("no block devices");
    }
    for d in &disks {
        println!(
            "{:<12} {:>10}  {:<28} {}",
            d.name,
            live_install::probe::human(d.bytes),
            truncate(&d.model, 28),
            d.verdict
        );
    }
    Ok(())
}

fn profiles(json: bool, dir: Option<PathBuf>) -> Result<(), String> {
    let dir = dir.unwrap_or_else(|| PathBuf::from(live_install::profile::DEFAULT_DIR));
    let list = live_install::profile::profiles(&dir).map_err(|e| e.to_string())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    for p in &list {
        println!(
            "{:<10} {:<24} {}{}",
            p.id,
            p.name,
            p.description,
            if p.default { "  (default)" } else { "" }
        );
    }
    Ok(())
}

#[cfg(feature = "gui")]
fn gui() -> Result<(), String> {
    live_install::ui::run()
}

#[cfg(not(feature = "gui"))]
fn gui() -> Result<(), String> {
    Err("built without the gui feature; rebuild with --features gui".into())
}

fn truncate(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

fn flag<'a>(argv: &[&'a str], name: &str) -> Option<&'a str> {
    argv.iter()
        .position(|a| *a == name)
        .and_then(|i| argv.get(i + 1).copied())
}

fn flag_u64(argv: &[&str], name: &str) -> Result<Option<u64>, String> {
    match flag(argv, name) {
        None => Ok(None),
        Some(v) => v
            .parse()
            .map(Some)
            .map_err(|_| format!("{name} takes a byte count, not {v:?}")),
    }
}

fn flag_path(argv: &[&str], name: &str) -> Option<PathBuf> {
    flag(argv, name).map(PathBuf::from)
}
