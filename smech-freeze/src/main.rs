#![forbid(unsafe_code)]
//! smech-freeze: write pins into rolling recipes (a stable snapshot), or thaw them again.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use smech_freeze::{Options, Outcome, exit_code, run};

const USAGE: &str = "usage: smech-freeze [--registry DIR] [--only NAME[,NAME...]] [--check] [--dry-run] [--thaw] [--refresh] [--cache DIR] [--maintainer 'Name <email>']";

fn main() -> ExitCode {
    let mut o = Options { registry: PathBuf::from("."), delay: Duration::from_millis(250), ..Options::default() };
    let mut cache: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--registry" => o.registry = args.next().map(PathBuf::from).unwrap_or_default(),
            "--only" => o.only = args.next().unwrap_or_default().split(',').map(str::to_string).collect(),
            "--cache" => cache = args.next().map(PathBuf::from),
            "--check" => o.check = true,
            "--dry-run" => o.dry_run = true,
            "--thaw" => o.thaw = true,
            "--refresh" => o.refresh = true,
            "--maintainer" => o.maintainer = args.next(),
            "--date" => o.timestamp = args.next().and_then(|s| s.parse().ok()),
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("smech-freeze: unknown argument `{other}`\n{USAGE}");
                return ExitCode::from(64);
            }
        }
    }
    if o.maintainer.is_none() {
        o.maintainer = std::env::var("SPK_MAINTAINER").ok();
    }
    o.cache = cache
        .or_else(|| std::env::var_os("SMECH_FREEZE_CACHE").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache/smech-freeze")))
        .unwrap_or_else(|| PathBuf::from(".smech-freeze-cache"));
    let rows = run(&o);
    let (mut changed, mut failed, mut unpinned, mut skipped) = (0, 0, 0, 0);
    for r in &rows {
        match &r.outcome {
            Outcome::Frozen { old, new } => {
                changed += 1;
                println!("{:<40} {} -> {}", r.recipe, old, new);
            }
            Outcome::Thawed => {
                changed += 1;
                println!("{:<40} thawed", r.recipe);
            }
            Outcome::Unpinned => {
                unpinned += 1;
                println!("{:<40} UNPINNED", r.recipe);
            }
            Outcome::Failed(e) => {
                failed += 1;
                println!("{:<40} FAILED: {e}", r.recipe);
            }
            Outcome::Skipped(_) => skipped += 1,
        }
    }
    let verb = if o.dry_run { "would change" } else { "changed" };
    println!("{verb} {changed}, failed {failed}, unpinned {unpinned}, skipped {skipped}");
    ExitCode::from(exit_code(&rows))
}
