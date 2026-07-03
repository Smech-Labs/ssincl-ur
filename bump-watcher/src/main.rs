//! `bump-watcher` -- level-triggered ABI-drift reconciler over a repo chain.
//!
//! `scan`  -- report-only: list every winner requiring a soname no winner
//!            provides (STALE = rebuild-due, MISSING = broken/absent dep).
//! `watch` -- reconcile loop: seed a release-bumped rebuild of each stranded
//!            consumer via designer-mcp, once per (consumer, provider,
//!            provider-nvr), dedup persisted in SQLite.
//!
//! See lib docs and docs/design/abi-rebuild.md.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use bump_watcher::db::Db;
use bump_watcher::seed::Designer;
use bump_watcher::watch::Reconciler;
use bump_watcher::{Drift, DriftKind, RepoAbi, compute_drift, parse_pins};

const SCAN_USAGE: &str = "usage: bump-watcher scan --repo <repo> [--repo <repo>...] \
                          --pins <pins.toml> [--floor <buildroot>] [--json]";
const WATCH_USAGE: &str = "usage: bump-watcher watch --repo <repo> [--repo <repo>...] \
                           --registry-root <dir> --designer-mcp 'CMD [ARGS...]' \
                           [--registry-name <name>] [--closure <name>] [--floor <buildroot>] \
                           [--state-root <dir>] [--interval <secs>] [--once] [--dry-run]";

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
    let mut chain: Vec<PathBuf> = Vec::new();
    let mut registry_root: Option<PathBuf> = None;
    let mut registry_name: Option<String> = None;
    let mut designer_mcp: Option<Vec<String>> = None;
    let mut closure = "abi-rebuilds".to_string();
    let mut floor: Option<PathBuf> = None;
    let mut state_root: Option<PathBuf> = None;
    let mut interval_secs: u64 = 900;
    let mut once = false;
    let mut dry_run = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--repo" => {
                if let Some(p) = args.next() {
                    chain.push(PathBuf::from(p));
                }
            }
            "--registry-root" => registry_root = args.next().map(PathBuf::from),
            "--registry-name" => registry_name = args.next(),
            "--designer-mcp" => {
                designer_mcp = args
                    .next()
                    .map(|s| s.split_whitespace().map(str::to_string).collect());
            }
            "--closure" => {
                if let Some(c) = args.next() {
                    closure = c;
                }
            }
            "--floor" => floor = args.next().map(PathBuf::from),
            "--state-root" => state_root = args.next().map(PathBuf::from),
            "--interval" => {
                if let Some(v) = args.next().and_then(|s| s.parse().ok()) {
                    interval_secs = v;
                }
            }
            "--once" => once = true,
            "--dry-run" => dry_run = true,
            other => {
                eprintln!("bump-watcher: unknown argument '{other}'\n{WATCH_USAGE}");
                return ExitCode::from(2);
            }
        }
    }

    if chain.is_empty() {
        eprintln!("bump-watcher watch: at least one --repo is required\n{WATCH_USAGE}");
        return ExitCode::from(2);
    }
    let Some(registry_root) = registry_root else {
        eprintln!("bump-watcher watch: --registry-root is required\n{WATCH_USAGE}");
        return ExitCode::from(2);
    };
    // Default the registry name to the registry root's basename, which is the
    // registry the designer-mcp server resolves it as.
    let registry_name = registry_name.unwrap_or_else(|| {
        registry_root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    let designer = if dry_run {
        // No designer contact in dry-run; a placeholder is never called.
        Designer::new(vec!["true".into()]).unwrap()
    } else {
        match designer_mcp {
            Some(cmd) => match Designer::new(cmd) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("bump-watcher watch: {e}\n{WATCH_USAGE}");
                    return ExitCode::from(2);
                }
            },
            None => {
                eprintln!("bump-watcher watch: --designer-mcp is required (unless --dry-run)\n{WATCH_USAGE}");
                return ExitCode::from(2);
            }
        }
    };

    let db_path = match resolve_state_db(state_root) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("bump-watcher watch: {e}");
            return ExitCode::from(2);
        }
    };
    let db = match Db::open(&db_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bump-watcher watch: open state db: {e}");
            return ExitCode::from(2);
        }
    };

    let recon = Reconciler {
        chain,
        registry_root,
        registry_name,
        floor,
        closure,
    };
    recon.watch(&designer, &db, Duration::from_secs(interval_secs), once, dry_run);
    ExitCode::SUCCESS
}

/// `<state-root>/bump-watcher/state.db`. State root is explicit, else
/// resolved from the deploy environment ($URLINUX_DATA_ROOT + deploy.env).
fn resolve_state_db(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    let state = match explicit {
        Some(root) => root,
        None => deploy_env::resolve_layout(None)
            .map(|(layout, _)| layout.state())
            .map_err(|e| format!("resolve state root: {e}"))?,
    };
    Ok(state.join("bump-watcher").join("state.db"))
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
