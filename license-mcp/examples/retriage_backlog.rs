//! Replay the exact-parser tiers over the stored unknown queue and book
//! what they answer.
//!
//! Nothing re-runs detection over stored evidence when the ladder gains
//! a tier, so rows queued before that tier existed stay queued forever
//! even though a rescan today would never produce them. They are not
//! awaiting judgment; the parser has the answer.
//!
//! Only the SPDX-tag short-circuit and the short-form notice readers
//! (the standard-notice table and the GNU grammar) are replayed --
//! exact parsers, no corpus state, no scoring. It mints no
//! pattern and records no curator decision.
//!
//!     cargo run -p license-mcp --example retriage_backlog -- <journal.sqlite>          # dry run
//!     cargo run -p license-mcp --example retriage_backlog -- <journal.sqlite> --apply
//!     cargo run -p license-mcp --example retriage_backlog -- <journal.sqlite> --undo
//!
//! Dry run by default. `--undo` puts every re-triaged row back; curator
//! resolutions carry a pattern id and are never touched.

use license_mcp::Journal;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: retriage_backlog <journal.sqlite> [--apply|--undo]");
        std::process::exit(2);
    };
    let mode = args.next().unwrap_or_default();
    // A misspelt --apply must not quietly become a dry run.
    if !["", "--apply", "--undo"].contains(&mode.as_str()) || args.next().is_some() {
        eprintln!("usage: retriage_backlog <journal.sqlite> [--apply|--undo]");
        std::process::exit(2);
    }
    let journal = Journal::open_or_init(std::path::Path::new(&path))?;

    if mode == "--undo" {
        let restored = journal.undo_retriage()?;
        println!("put {restored} re-triaged rows back in the queue");
        return Ok(());
    }

    let apply = mode == "--apply";
    let r = journal.retriage_unresolved(apply)?;
    let answered = r.by_spdx_tag + r.by_standard_notice + r.by_gnu_notice;

    println!(
        "{} {} unresolved rows",
        if apply {
            "re-triaged"
        } else {
            "would re-triage"
        },
        answered
    );
    println!(
        "  of {} visited ({:.1}%)",
        r.visited,
        answered as f64 * 100.0 / r.visited.max(1) as f64
    );
    println!("  {:>7} by SPDX tag", r.by_spdx_tag);
    println!("  {:>7} by standard notice", r.by_standard_notice);
    println!("  {:>7} by GNU notice grammar", r.by_gnu_notice);
    println!(
        "  {:>7} left queued -- no exact parser has an answer",
        r.left_unanswered
    );
    if r.left_tag_conflict > 0 {
        println!(
            "  {:>7} left queued -- two different SPDX tags declared, a real review question",
            r.left_tag_conflict
        );
    }

    println!("\nbooked as:");
    let mut by_spdx: Vec<_> = r.by_spdx.iter().collect();
    by_spdx.sort_by_key(|(spdx, n)| (std::cmp::Reverse(**n), (*spdx).clone()));
    for (spdx, n) in by_spdx.iter().take(20) {
        println!("  {n:>7}  {spdx}");
    }
    if by_spdx.len() > 20 {
        println!("  ... and {} more expressions", by_spdx.len() - 20);
    }

    if !apply {
        println!("\ndry run -- nothing written. re-run with --apply.");
    } else {
        println!("\nreversible: re-run with --undo.");
    }
    Ok(())
}
