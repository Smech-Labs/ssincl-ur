//! `bump-watcher` -- level-triggered ABI-drift reconciler over a repo chain.
//!
//! `scan`  -- report-only: list every winner requiring a soname no winner
//!            provides (STALE = rebuild-due, MISSING = broken/absent dep).
//! `watch` -- reconcile loop over the dispatcher's active release registries
//!            (discovered from dispatch.toml, not a hardcoded list): seed a
//!            release-bumped rebuild of each stranded consumer via
//!            designer-mcp, once per (consumer, provider, provider-nvr),
//!            dedup persisted in SQLite.
//!
//! See lib docs and docs/design/abi-rebuild.md.

use std::path::PathBuf;
use std::process::ExitCode;

use bump_watcher::config;
use bump_watcher::db::Db;
use bump_watcher::seed::Designer;
use bump_watcher::{Drift, DriftKind, RepoAbi, compute_drift, parse_pins};
use deploy_env::Layout;

const SCAN_USAGE: &str = "usage: bump-watcher scan --repo <repo> [--repo <repo>...] \
                          --pins <pins.toml> [--floor <buildroot>] [--json]";
const WATCH_USAGE: &str = "usage: bump-watcher watch [--config <file>] [--data-root <dir>] \
                           [--once] [--dry-run]\n  \
                           The watched repos are the dispatcher's ACTIVE release registries, \
                           discovered from <data-root>/config/dispatch.toml -- not a hardcoded \
                           list. Closures, interval, floor, the designer-mcp command and an \
                           optional explicit [[layer]] override are read from \
                           <data-root>/config/bump-watcher.toml (or --config); every path is \
                           derived from the data root (--data-root, else URLINUX_DATA_ROOT).";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("scan") => cmd_scan(args),
        Some("watch") => cmd_watch(args),
        _ => {
            eprintln!("{SCAN_USAGE}\n{WATCH_USAGE}");
            ExitCode::from(2)
        }
    }
}

fn cmd_scan(mut args: impl Iterator<Item = String>) -> ExitCode {
    let mut chain: Vec<PathBuf> = Vec::new();
    let mut pins_path: Option<PathBuf> = None;
    let mut floor: Option<PathBuf> = None;
    let mut json = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--repo" => {
                if let Some(p) = args.next() {
                    chain.push(PathBuf::from(p));
                }
            }
            "--pins" => pins_path = args.next().map(PathBuf::from),
            "--floor" => floor = args.next().map(PathBuf::from),
            "--json" => json = true,
            other => {
                eprintln!("bump-watcher: unknown argument '{other}'\n{SCAN_USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    if chain.is_empty() {
        eprintln!("bump-watcher scan: at least one --repo is required\n{SCAN_USAGE}");
        return ExitCode::from(2);
    }
    let Some(pins_path) = pins_path else {
        eprintln!("bump-watcher scan: --pins is required\n{SCAN_USAGE}");
        return ExitCode::from(2);
    };
    let Ok(pins_text) = std::fs::read_to_string(&pins_path) else {
        eprintln!("bump-watcher scan: cannot read pins file {}", pins_path.display());
        return ExitCode::from(2);
    };
    let pins = parse_pins(&pins_text);
    if pins.is_empty() {
        eprintln!("bump-watcher scan: no [pins] entries in {}", pins_path.display());
        return ExitCode::from(2);
    }

    let chain_refs: Vec<&std::path::Path> = chain.iter().map(PathBuf::as_path).collect();
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&chain_refs, &pins);
    for note in &notes {
        eprintln!("bump-watcher scan: {note}");
    }
    if repo_abi.recipes.is_empty() {
        eprintln!("bump-watcher scan: no winners resolved -- wrong --repo/--pins?");
        return ExitCode::from(2);
    }
    let floor_abi = floor.as_deref().map(RepoAbi::load_disk_max).unwrap_or_default();
    let drift = compute_drift(&repo_abi, &floor_abi);
    let stale = drift.iter().filter(|d| d.kind == DriftKind::Stale).count();
    let missing = drift.len() - stale;

    if json {
        match serde_json::to_string_pretty(&drift) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("bump-watcher scan: json encode failed: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        for d in &drift {
            println!("{}", format_drift(d));
        }
    }

    eprintln!(
        "bump-watcher scan: {} recipe(s), {} stale (rebuild-due), {} missing (broken dep)",
        repo_abi.recipes.len(),
        stale,
        missing,
    );
    if stale > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

fn cmd_watch(mut args: impl Iterator<Item = String>) -> ExitCode {
    let mut data_root: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut once = false;
    let mut dry_run = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-root" => data_root = args.next().map(PathBuf::from),
            "--config" => config_path = args.next().map(PathBuf::from),
            "--once" => once = true,
            "--dry-run" => dry_run = true,
            other => {
                eprintln!("bump-watcher: unknown argument '{other}'\n{WATCH_USAGE}");
                return ExitCode::from(2);
            }
        }
    }

    let layout = match data_root {
        Some(root) => Layout::new(root),
        None => match deploy_env::resolve_layout(None) {
            Ok((layout, _)) => layout,
            Err(e) => {
                eprintln!("bump-watcher watch: resolve data root: {e}\n{WATCH_USAGE}");
                return ExitCode::from(2);
            }
        },
    };
    let resolved = match config::resolve(&layout, config_path.as_deref(), &default_designer_mcp_bin()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("bump-watcher watch: {e}");
            return ExitCode::from(2);
        }
    };

    // No designer contact in dry-run; a placeholder is never called.
    let designer = if dry_run {
        Designer::new(vec!["true".into()]).unwrap()
    } else {
        match Designer::new(resolved.designer_command.clone()) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("bump-watcher watch: {e}");
                return ExitCode::from(2);
            }
        }
    };
    let db = match Db::open(&resolved.db_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bump-watcher watch: open state db: {e}");
            return ExitCode::from(2);
        }
    };

    resolved
        .reconciler
        .watch(&designer, &db, resolved.interval, once, dry_run);
    ExitCode::SUCCESS
}

/// The designer-mcp binary shipped alongside this executable
/// (`<exe-dir>/designer-mcp`), so a `cargo run` / deployed layout finds it
/// without configuration. Overridable via the config's `designer_mcp`.
fn default_designer_mcp_bin() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("designer-mcp")))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "designer-mcp".to_string())
}

fn format_drift(d: &Drift) -> String {
    let tag = match d.kind {
        DriftKind::Stale => "STALE  ",
        DriftKind::Missing => "MISSING",
    };
    let hint = match &d.bumped_provider {
        Some(p) => format!(" (repo provides bumped soname via {p})"),
        None => String::new(),
    };
    format!("{tag} {}-{} requires {}{}", d.recipe, d.nvr, d.soname.as_str(), hint)
}
